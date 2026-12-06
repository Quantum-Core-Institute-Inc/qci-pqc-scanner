"""Load scan-wide and application-scoped ownership metadata."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re

_FIELDS = ("owner", "system", "data_lifetime")
_SECTIONS = {"defaults", "applications"}
_DURATION = re.compile(r"[1-9][0-9]* (?:hour|day|week|month|year)s?")


@dataclass(frozen=True)
class Ownership:
    owner: str = ""
    system: str = ""
    data_lifetime: str = ""


@dataclass(frozen=True)
class OwnershipConfig:
    defaults: Ownership
    applications: dict[str, Ownership]


def _unique_object(items: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"Duplicate metadata key {key!r}")
        result[key] = value
    return result


def _ownership(raw: object, location: str, *, legacy: bool = False) -> Ownership:
    if not isinstance(raw, dict):
        raise ValueError(f"{location} must be a JSON object")
    if not legacy and (unknown := raw.keys() - set(_FIELDS)):
        raise ValueError(f"{location} has unknown fields: {', '.join(sorted(unknown))}")
    values = {}
    for field in _FIELDS:
        value = raw.get(field)
        if value is None or (legacy and value == ""):
            continue
        if not isinstance(value, str) or not value.strip() or (not legacy and len(value.splitlines()) != 1):
            raise ValueError(f"{location}.{field} must be a non-empty string or null")
        if not legacy:
            value = value.strip()
            if field == "data_lifetime" and not _DURATION.fullmatch(value):
                raise ValueError(f"{location}.data_lifetime must be a positive duration such as '7 years', or null")
        values[field] = value
    return Ownership(**values)


def _validate_path(name: str, scan_root: Path) -> None:
    relative = PurePosixPath(name)
    if (
        relative.is_absolute() or PureWindowsPath(name).drive or "\\" in name
        or ".." in relative.parts or relative.as_posix() != name
    ):
        raise ValueError(f"Application path {name!r} must be a normalized scan-relative directory")
    try:
        actual = (scan_root / name).resolve()
        if not actual.is_relative_to(scan_root):
            raise ValueError(f"Application path {name!r} leaves the scan root")
        if actual.is_dir():
            return
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Cannot inspect application path {name!r}: {exc}") from exc
    raise ValueError(f"Application path {name!r} is not a directory in the scan")


def load_ownership(path: Path, scan_root: Path) -> OwnershipConfig:
    """Read the legacy flat document or the structured ownership format."""
    raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(raw, dict):
        raise ValueError("Ownership metadata must be a JSON object")
    if not (_SECTIONS & raw.keys()):
        return OwnershipConfig(_ownership(raw, "metadata", legacy=True), {})

    if unknown := raw.keys() - _SECTIONS:
        raise ValueError(f"Structured metadata accepts only defaults and applications; found {', '.join(sorted(unknown))}")

    defaults = _ownership(raw.get("defaults", {}), "defaults")
    apps = raw.get("applications", {})
    if not isinstance(apps, dict):
        raise ValueError("applications must be a JSON object keyed by application path")
    root = scan_root.resolve()
    applications = {}
    for name, config in apps.items():
        _validate_path(name, root)
        applications[name] = _ownership(config, f"applications[{name!r}]")
    return OwnershipConfig(defaults, applications)
