"""Resolve OpenSSL package evidence in a flattened Debian-family root filesystem."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
import re

from .models import ImageLibraryEvidence

DPKG_STATUS = Path("var/lib/dpkg/status")
OPENSSL_ABI = re.compile(r"lib(?:ssl|crypto)\.so\.[0-9]+(?:\.[0-9]+)*")
_OPENSSL_PACKAGE = re.compile(r"libssl[0-9][0-9.a-z]*")


@dataclass(frozen=True)
class PackageFile:
    package: str
    version: str
    architecture: str
    path: Path
    ownership: Path


def elf_identity(header: bytes) -> bytes:
    # Class, byte order and e_machine, in its encoded byte order.
    if (
        len(header) >= 20 and header.startswith(b"\x7fELF")
        and header[4] in {1, 2} and header[5] in {1, 2}
    ):
        return header[4:6] + header[18:20]
    return b""


def _text(root: Path, path: Path) -> str:
    try:
        actual = (root / path).resolve()
        if actual.is_relative_to(root) and actual.is_file():
            return actual.read_text(encoding="utf-8")
    except (OSError, RuntimeError, UnicodeError):
        pass
    return ""


def _package_files(root: Path) -> dict[Path, set[PackageFile]]:
    owners = defaultdict(set)
    # Continuation and description fields cannot supply identity.
    for paragraph in re.split(r"\n\s*\n", _text(root, DPKG_STATUS)):
        fields = {}
        duplicate = False
        for line in paragraph.splitlines():
            key, sep, value = line.partition(":")
            if sep and key in {"Package", "Status", "Version", "Architecture"}:
                duplicate |= key in fields
                fields[key] = value.strip()
        package, version, architecture = (fields.get(key, "") for key in ("Package", "Version", "Architecture"))
        if (
            duplicate or fields.get("Status") != "install ok installed"
            or not _OPENSSL_PACKAGE.fullmatch(package)
            or not re.fullmatch(r"[a-z0-9-]+", architecture)
            or not re.fullmatch(r"[0-9][0-9A-Za-z.+:~\-]*", version)
        ):
            continue
        info = DPKG_STATUS.parent / "info"
        for ownership in (info / f"{package}:{architecture}.list", info / f"{package}.list"):
            for entry in _text(root, ownership).splitlines():
                path = Path(entry)
                if path.is_absolute() and ".." not in path.parts and OPENSSL_ABI.fullmatch(path.name):
                    relative = path.relative_to(path.anchor)
                    listed = root / relative
                    try:
                        actual = listed.resolve()
                        if not actual.is_relative_to(root) or listed.is_symlink() or not actual.is_file():
                            continue
                    except (OSError, RuntimeError):
                        continue
                    owners[actual].add(PackageFile(package, version, architecture, relative, ownership))
    return owners


def openssl_image_evidence(
    root: Path, archive: str, library_paths: list[Path], imports: list[tuple[Path, str, bytes]],
) -> list[tuple[Path, ImageLibraryEvidence]]:
    """Match an ELF import to a unique, package-owned library file of the same ELF ABI."""
    if not imports:
        return []
    owners = _package_files(root)
    candidates = defaultdict(dict)
    for relative in library_paths:
        try:
            actual = (root / relative).resolve()
            if not actual.is_relative_to(root) or not actual.is_file():
                continue
            with actual.open("rb") as stream:
                header = stream.read(20)
                identity = elf_identity(header)
                order = "little" if identity and header[5] == 1 else "big"
                if int.from_bytes(header[16:18], order) != 3:  # ET_DYN
                    continue
        except (OSError, RuntimeError):
            continue
        if identity:
            versions = candidates[(relative.name, identity)].setdefault(actual, set())
            versions.update(owners.get(actual, ()))

    results = []
    for consumer, abi, identity in imports:
        available = candidates[(abi, identity)]
        records = next(iter(available.values())) if len(available) == 1 else set()
        if len(records) == 1:
            (record,) = records
            evidence = ImageLibraryEvidence(
                archive, abi, record.package, record.version, record.architecture,
                record.path.as_posix(), record.ownership.as_posix(),
            )
        else:
            evidence = ImageLibraryEvidence(archive, abi)
        results.append((consumer, evidence))
    return results
