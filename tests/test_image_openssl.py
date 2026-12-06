import io
import json
import struct
import tarfile

from click.testing import CliRunner

from qci_pqc.artifacts import scan_images
from qci_pqc.cli import cli

ABI = "libssl.so.3"
LIBRARY_PATH = f"usr/lib/x86_64-linux-gnu/{ABI}"


def _elf(*, needed=None, machine=62):
    """Small ELF64 with a mapped string table at a virtual address distinct from its file offset."""
    data = bytearray(384)
    struct.pack_into("<4sBBBB", data, 0, b"\x7fELF", 2, 1, 1, 0)
    struct.pack_into("<HHI", data, 16, 3, machine, 1)
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HHH", data, 52, 64, 56, 2 if needed else 1)
    base = 0x400000
    struct.pack_into("<II6Q", data, 64, 1, 5, 0, base, base, len(data), len(data), 4096)
    if needed:
        dynamic, strings = 192, 288
        entries = ((1, 1), (5, base + strings), (10, len(needed) + 2), (0, 0))
        struct.pack_into("<II6Q", data, 120, 2, 4, dynamic, base + dynamic, base + dynamic, 64, 64, 8)
        for index, entry in enumerate(entries):
            struct.pack_into("<qQ", data, dynamic + 16 * index, *entry)
        data[strings + 1:strings + 1 + len(needed)] = needed.encode()
    return bytes(data)


def _write_image(path, version, *, include_owner=True, duplicate=False, conflicts=False, machine=62, owned_alias=False):
    status = f"Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nVersion: {version}\n"
    if conflicts:
        status += "\n" + status.replace(version, version + "+conflict")
    files = {
        "usr/bin/client": _elf(needed=ABI),
        LIBRARY_PATH: _elf(machine=machine),
        "var/lib/dpkg/status": status.encode(),
    }
    if include_owner:
        files["var/lib/dpkg/info/libssl3:amd64.list"] = f"/{f'usr/lib/{ABI}' if owned_alias else LIBRARY_PATH}\n".encode()
    if duplicate:
        files[f"opt/vendor/{ABI}"] = _elf()
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w") as archive:
        for name, data in files.items():
            item = tarfile.TarInfo(name)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
        link = tarfile.TarInfo(f"usr/lib/{ABI}")
        link.type = tarfile.SYMTYPE
        link.linkname = f"/{LIBRARY_PATH}"
        archive.addfile(link)


def test_image_package_versions_are_scoped_to_each_archive(tmp_path):
    scan = tmp_path / "input"
    first = "3.0.16-1~deb12u1"
    second = "3.0.17-1~deb12u2"
    _write_image(scan / "billing/image.tar", first)
    _write_image(scan / "settlement/image.tar", second)
    _write_image(scan / "unknown/image.tar", first, include_owner=False)
    _write_image(scan / "ambiguous/image.tar", second, duplicate=True)
    _write_image(scan / "conflicting/image.tar", first, conflicts=True)
    _write_image(scan / "wrong_arch/image.tar", second, machine=183)
    _write_image(scan / "alias_only/image.tar", first, owned_alias=True)
    expected = {
        "billing/image.tar": first, "settlement/image.tar": second,
        "unknown/image.tar": None, "ambiguous/image.tar": None,
        "conflicting/image.tar": None, "wrong_arch/image.tar": None, "alias_only/image.tar": None,
    }
    hits = [f for f in scan_images(scan) if f.image_library is not None]
    assert len(hits) == len(expected)
    assert {f.image_library.archive: f.image_library.version for f in hits} == expected
    assert all(f.image_library.abi == ABI and f.evidence_path.endswith(":usr/bin/client") for f in hits)
    assert all(f.parameter_set is None for f in hits)

    output = tmp_path / "out"
    result = CliRunner().invoke(cli, ["scan", str(scan), "--out", str(output), "--reproducible"])
    assert (output / "cbom.json").is_file(), result.output
    graph = json.loads((output / "graph.json").read_text())
    assert {row["app_path"]: row["image_library_evidence"]["version"]
            for row in graph if "image_library_evidence" in row} == expected

    bom = json.loads((output / "cbom.json").read_text())
    nodes = {c["bom-ref"]: c for c in bom["components"]}
    dependencies = {d["ref"]: d for d in bom["dependencies"]}
    actual = {}
    for ref, node in nodes.items():
        props = {p["name"]: p["value"] for p in node.get("properties", [])}
        if "qci:imageArchive" not in props:
            continue
        archive = props["qci:imageArchive"]
        version = node.get("version")
        actual[archive] = version
        assert props["qci:libraryAbi"] == ABI
        assert props["qci:versionStatus"] == ("observed" if version else "unknown")
        assert props.get("qci:libraryPath") == (LIBRARY_PATH if version else None)
        if version:
            assert props["qci:versionSource"] == "var/lib/dpkg/status"
            assert props["qci:packageOwnershipSource"] == "var/lib/dpkg/info/libssl3:amd64.list"
        app_ref = props["qci:applicationRef"]
        assert nodes[app_ref]["type"] == "container"
        assert nodes[app_ref]["name"] == archive
        assert ref in dependencies[app_ref]["dependsOn"]

    assert actual == expected
