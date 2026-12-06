import json

from click.testing import CliRunner

from qci_pqc.cli import cli


def write_sbom(path, version, *, direct=True, purl_version=None):
    path.write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "service", "bom-ref": "app"}},
        "dependencies": [{"ref": "app", "dependsOn": ["pyca"] if direct else []}],
        "components": [{
            "type": "library", "name": "cryptography", "bom-ref": "pyca",
            "version": version, "purl": "pkg:pypi/cryptography@" + (purl_version or version),
        }],
    }), encoding="utf-8")


def test_cli_scopes_versions_and_reports_conflicts(tmp_path):
    root = tmp_path / "source"
    out = tmp_path / "out"
    files = {
        "shared/sealing.py": """\
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def seal(key, nonce, body):
    return AESGCM(key).encrypt(nonce, body, None)
""",
    }
    args = []
    for app, version, requirement, direct, purl_version in [
        ("billing", "42.0.8", ">=42,<49", True, None),
        ("auth", "48.0.0", None, True, None),
        ("conflict", "42.0.8", "==48.0.0", True, None),
        ("unlinked", "42.0.8", None, False, None),
        ("inconsistent", "42.0.8", None, True, "48.0.0"),
    ]:
        app_path = f"services/{app}"
        files[f"{app_path}/service.py"] = (
            "from shared.sealing import seal\n"
            "def call(key, nonce, body):\n"
            "    return seal(key, nonce, body)\n"
        )
        if requirement:
            files[f"{app_path}/requirements.txt"] = "cryptography" + requirement
        sbom = tmp_path / f"{app}.cdx.json"
        write_sbom(sbom, version, direct=direct, purl_version=purl_version)
        args.extend(["--sbom", app_path, str(sbom)])

    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")

    result = CliRunner().invoke(cli, ["scan", str(root), "--out", str(out), "--reproducible", *args])
    assert result.exit_code == 0, result.output
    rows = {
        row["app_path"]: row.get("library_attribution")
        for row in json.loads((out / "graph.json").read_text())
        if row.get("python_wrapper")
    }
    assert rows["services/billing"]["version"] == "42.0.8"
    assert rows["services/auth"]["version"] == "48.0.0"
    assert rows["services/auth"]["version_status"] == "supplied"
    assert rows["services/auth"]["dependency_manifest"] is None
    assert rows["services/conflict"]["version_status"] == "conflicting"
    assert rows["services/conflict"]["version"] is None
    assert rows["services/inconsistent"]["version_status"] == "unknown"
    assert rows["services/unlinked"] is None
    bom = json.loads((out / "cbom.json").read_text())
    libraries = {}
    for comp in bom["components"]:
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        if "qci:sbomSource" in props:
            assert len(props["qci:sbomSha256"]) == 64
            assert props["qci:sbomComponentRef"] == "pyca"
            libraries[props["qci:sbomSource"]] = comp
    assert libraries["auth.cdx.json"]["version"] == "48.0.0"
    assert "version" not in libraries["conflict.cdx.json"]


def test_cli_rejects_ambiguous_or_invalid_sbom_scope(tmp_path):
    sbom = tmp_path / "example.cdx.json"
    write_sbom(sbom, "42.0.8")
    scan = ["scan", str(tmp_path)]
    for args, message in [
        (["--sbom", "../outside", str(sbom)], "normalized scan-relative"),
        (["--sbom", ".", str(sbom)] * 2, "only one SBOM"),
    ]:
        result = CliRunner().invoke(cli, scan + args)
        assert result.exit_code == 2
        assert message in result.output
