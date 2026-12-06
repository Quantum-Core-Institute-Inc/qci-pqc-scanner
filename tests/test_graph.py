from pathlib import Path
from qci_pqc.graph import link
from qci_pqc.models import Finding, QuantumStatus

def test_link():
    f = Finding(id="1", evidence_path="requirements.txt", evidence_line=1, evidence_snippet="cryptography==48", family="Python-cryptography", role="dependency", quantum_status=QuantumStatus.VULNERABLE, source_scanner="qci-deps", parameter_set="48")
    edges = link([f], Path("/apps/pay"))
    assert edges[0]["app"] == "pay"
    assert edges[0]["library"] == "Python-cryptography"


def test_nearest_manifest_distinguishes_workspace_packages(tmp_path):
    for name in (
        "package.json", "packages/edge/api/package.json",
        "packages/payments/api/package.json", "packages/payments/api/package-lock.json",
        "packages/edge/api/src/package-lock.json",
    ):
        manifest = tmp_path / name
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text("{}")

    paths = [
        "packages/edge/api/src/index.js",
        str(tmp_path / "packages/payments/api/src/index.js"),
        "packages/payments/api/package-lock.json",
        "shared/index.js",
        "../elsewhere/index.js",
    ]
    findings = [
        Finding(
            id=str(index), evidence_path=path, evidence_line=1,
            evidence_snippet="", family="example", quantum_status=QuantumStatus.UNKNOWN,
            source_scanner="qci-deps" if index == 2 else "qci-pattern",
        )
        for index, path in enumerate(paths)
    ]

    rows = link(findings, tmp_path)
    assert [row["app_path"] for row in rows] == [
        "packages/edge/api", "packages/payments/api", "packages/payments/api", ".", ".",
    ]
    assert [row["app_manifest"] for row in rows] == [
        "packages/edge/api/package.json", "packages/payments/api/package.json",
        "packages/payments/api/package.json", "package.json", None,
    ]
    assert rows[3]["app"] == rows[4]["app"] == tmp_path.name
    assert rows[2]["library"] == "example"
    assert rows[0]["library"] == ""


def test_cli_reports_use_the_same_service_boundaries(tmp_path):
    import json

    from click.testing import CliRunner

    from qci_pqc.cli import cli

    workspace = tmp_path / "workspace"
    for name, version in (("billing", "2.0"), ("settlement", "3.0")):
        service = workspace / "services" / name
        service.mkdir(parents=True)
        (service / "requirements.txt").write_text(f"cryptography=={version}\n")
        (service / "worker.py").write_text("import hashlib\nhashlib.sha256(b'example')\n")

    out = tmp_path / "results"
    result = CliRunner().invoke(cli, ["scan", str(workspace), "--out", str(out), "--reproducible"])
    assert result.exit_code == 0, result.output
    rows = json.loads((out / "graph.json").read_text())
    for name, version in (("billing", "2.0"), ("settlement", "3.0")):
        app = f"services/{name}"
        manifest = f"{app}/requirements.txt"
        assert any(row["path"] == f"{app}/worker.py" and row["app_manifest"] == manifest for row in rows)
        assert any(
            row["path"] == manifest and row["app"] == app
            and row["library"] == "cryptography" and row["implemented_by"] == version
            for row in rows
        )
        assert f"<td>{app}</td>" in (out / "report.html").read_text()
