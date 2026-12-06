import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from qci_pqc.cli import cli
from qci_pqc.python_links import dependencies, python_calls


# Keep the scanner from inventorying the Python code embedded in this test.
HASH_CALL = "hashes" + ".SHA" + "256()"
IMPORT = "from cryptography.hazmat.primitives import hashes\n"


@pytest.mark.parametrize(
    "source",
    [
        f"# {IMPORT}{HASH_CALL}",
        f"{IMPORT}def f(hashes):\n    return {HASH_CALL}",
        f"{IMPORT}hashes = use_local_hashes()\n{HASH_CALL}",
        f"{IMPORT}from somewhere import *\n{HASH_CALL}",
        f"if enabled:\n    {IMPORT}{HASH_CALL}",
        f"{IMPORT}obj.{HASH_CALL}",
        f"{IMPORT}{HASH_CALL}; {HASH_CALL}",
    ],
)
def test_python_calls_omit_ambiguous_imports(source):
    assert python_calls(source) == {}


def test_python_call_recognizes_an_explicit_alias():
    uses = python_calls(IMPORT.rstrip() + " as algorithms\n" + HASH_CALL.replace("hashes", "algorithms"))
    [(key, (package, api, line))] = uses.items()
    assert key == (2, "SHA-256")
    assert package == "cryptography" and api.endswith(".SHA" + "256") and line == 1


def test_scan_links_each_python_app_to_its_own_dependency(tmp_path):
    root = tmp_path / "workspace"
    for name, version in (("billing", "42.0.8"), ("settlement", "48.0.0")):
        service = root / "services" / name
        service.mkdir(parents=True)
        (service / "pyproject.toml").write_text('[project]\ndependencies = ["cryptography>=42"]\n')
        (service / "poetry.lock").write_text(f'[[package]]\nname = "cryptography"\nversion = "{version}"\n')
        (service / "worker.py").write_text(IMPORT + HASH_CALL + "\n")
        (service / "stdlib.py").write_text("import hashlib\n" + "hashlib." + "sha256(b'x')\n")
    other = root / "services" / "range_only"
    other.mkdir()
    (other / "requirements.txt").write_text("cryptography>=42\n")
    (other / "worker.py").write_text(IMPORT + HASH_CALL + "\n")
    local = root / "services" / "local_module"
    local.mkdir()
    (local / "cryptography.py").write_text("pass\n")
    (local / "requirements.txt").write_text("cryptography==48.0.0\n")
    (local / "worker.py").write_text(IMPORT + HASH_CALL + "\n")

    out = tmp_path / "results"
    result = CliRunner().invoke(cli, ["scan", str(root), "--out", str(out), "--reproducible"])
    assert result.exit_code == 0, result.output
    graph = json.loads((out / "graph.json").read_text())
    attributed = [row for row in graph if "library_attribution" in row]
    assert len(attributed) == 3
    assert all(row["path"] == f"{row['app_path']}/worker.py" for row in attributed)
    linked = {row["app_path"]: row["library_attribution"] for row in attributed}
    assert set(linked) == {"services/billing", "services/settlement", "services/range_only"}
    for app, version in (("billing", "42.0.8"), ("settlement", "48.0.0")):
        path = f"services/{app}"
        evidence = linked[path]
        assert evidence["version"] == version and evidence["version_status"] == "resolved"
        assert evidence["dependency_manifest"] == f"{path}/pyproject.toml"
        assert evidence["version_source"] == f"{path}/poetry.lock"
        assert evidence["import_line"] == 1 and evidence["call_line"] == 2
    assert linked["services/range_only"]["version_status"] == "unknown"
    assert linked["services/range_only"]["version"] is None
    assert "48.0.0 (resolved)" in (out / "report.html").read_text()

    bom = json.loads((out / "cbom.json").read_text())

    def walk(components):
        for component in components:
            yield component
            yield from walk(component.get("components", []))

    def props(component):
        return {prop["name"]: prop["value"] for prop in component.get("properties", [])}

    components = {component["bom-ref"]: component for component in walk(bom["components"])}
    assert len(components) == sum(1 for _ in walk(bom["components"]))
    root_ref = bom["metadata"]["component"]["bom-ref"]
    assert root_ref not in components
    valid_refs = {root_ref, *components}
    dependencies = {dep["ref"]: dep for dep in bom["dependencies"]}
    assert len(dependencies) == len(bom["dependencies"])
    for ref, dep in dependencies.items():
        assert {ref, *dep.get("provides", []), *dep.get("dependsOn", [])} <= valid_refs
    for component in components.values():
        assert all(value in valid_refs for name, value in props(component).items() if name.endswith("Ref"))

    for service, version in (("billing", "42.0.8"), ("settlement", "48.0.0"), ("range_only", None)):
        app_path = f"services/{service}"
        app_ref, = (
            ref for ref, component in components.items()
            if component["type"] == "application" and props(component).get("qci:applicationPath") == app_path
        )
        assert app_ref in dependencies[root_ref]["dependsOn"]
        finding_ref, = (
            ref for ref, component in components.items()
            if component["type"] == "cryptographic-asset"
            and any(o["location"] == f"{app_path}/worker.py" for o in component["evidence"]["occurrences"])
        )
        finding = components[finding_ref]
        assert props(finding)["qci:applicationRef"] == app_ref
        library_ref = props(finding)["qci:libraryRef"]
        assert {finding_ref, library_ref} <= set(dependencies[app_ref]["dependsOn"])
        assert dependencies[library_ref]["provides"] == [finding_ref]
        library = components[library_ref]
        assert props(library)["qci:applicationRef"] == app_ref
        assert library.get("version") == version
        assert props(library)["qci:versionStatus"] == ("resolved" if version else "unknown")
        if version:
            assert props(library)["qci:versionSource"] == f"{app_path}/poetry.lock"
        else:
            assert "qci:versionSource" not in props(library) and "@" not in library["purl"]

    for component in components.values():
        if component["type"] == "cryptographic-asset":
            occurrences = component["evidence"]["occurrences"]
            if any(o["location"].endswith("/stdlib.py") or "local_module" in o["location"] for o in occurrences):
                assert "qci:libraryRef" not in props(component)

    # Adding an earlier finding changes ordinal scanner IDs. Existing CBOM links remain stable.
    early = root / "early.py"
    early.write_text("import hashlib\n" + "hashlib." + "sha256(b'y')\n")
    second = CliRunner().invoke(cli, ["scan", str(root), "--out", str(out), "--reproducible"])
    assert second.exit_code == 0, second.output
    later = json.loads((out / "cbom.json").read_text())
    assert set(components) < {c["bom-ref"] for c in walk(later["components"])}


def test_dependency_versions_distinguish_pin_and_conflicting_locks(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("cryptography==48.0.0\n")
    assert dependencies(tmp_path, Path("."))["cryptography"]["version_status"] == "declared"

    lock = tmp_path / "poetry.lock"
    lock.write_text('[[package]]\nname = "cryptography"\nversion = "42.0.8"\n')
    assert dependencies(tmp_path, Path("."))["cryptography"]["version_status"] == "unknown"

    lock.write_text(lock.read_text() + '[[package]]\nname = "cryptography"\nversion = "48.0.0"\n')
    assert dependencies(tmp_path, Path("."))["cryptography"]["version"] is None
