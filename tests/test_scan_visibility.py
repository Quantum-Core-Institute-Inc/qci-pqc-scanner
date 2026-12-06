import json

from click.testing import CliRunner

from qci_pqc.cli import cli


def test_visibility_distinguishes_checked_in_settings_from_runtime(tmp_path):
    source = tmp_path / "source"
    excluded = source / "node_modules" / "hidden"
    excluded.mkdir(parents=True)
    (excluded / "config.txt").write_text("ignored\n")
    (source / "listeners.tf").write_text(
        'resource "aws_lb_listener" "known" {\n'
        '  protocol = "HTTPS"\n'
        '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n'
        '}\n'
        'resource "aws_lb_listener" "unknown" {\n'
        '  protocol = "HTTPS"\n'
        '  ssl_policy = var.policy\n'
        '}\n'
    )
    (source / "invalid.der").write_bytes(b"\x00invalid")
    sbom = tmp_path / "deps.cdx.json"
    sbom.write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"bom-ref": "service"}},
        "dependencies": [{"ref": "service", "dependsOn": []}],
    }))

    out = tmp_path / "out"
    result = CliRunner().invoke(cli, [
        "scan", str(source), "--out", str(out), "--sbom", ".", str(sbom), "--json",
    ])
    assert result.exit_code == 1  # The certificate parse exclusion still marks the scan incomplete.
    coverage_path = out / "scan-coverage.json"
    assert json.loads(result.stdout)["outputs"]["scan_coverage"] == str(coverage_path)
    visibility = json.loads(coverage_path.read_text())["visibility"]
    layers = {layer["id"]: layer for layer in visibility["layers"]}
    assert layers["source_config"]["status"] == "partially_inspected"
    assert layers["infrastructure"]["status"] == "partially_inspected"
    assert layers["certificates_keys"]["status"] == "skipped"
    assert layers["supplied_sboms"]["status"] == "inspected"
    assert visibility["supplied_sboms"] == [{"app_path": ".", "file": "deps.cdx.json"}]
    for key in ("deployed_configuration", "network", "kms_hsm", "identity"):
        assert (layers[key]["status"], layers[key]["inputs_inspected"]) == ("unavailable", 0)

    settings = {entry["resource"].split(".")[-1]: entry for entry in visibility["infrastructure_settings"]}
    assert settings["known"]["minimum_tls_version"] == "TLSv1.2"
    assert settings["known"]["value_path"] == "listeners.tf"
    assert settings["known"]["value_line"] == 3
    assert settings["known"]["unresolved"] is False
    assert settings["unknown"]["unresolved"] is True
    assert settings["unknown"]["reference"] == "var.policy"
    assert settings["unknown"]["line"] == 7
    assert settings["unknown"]["finding_id"]
    assert {row["path"] for row in visibility["exclusions"]} >= {"node_modules", "invalid.der"}

    cbom = json.loads((out / "cbom.json").read_text())
    props = {prop["name"]: prop["value"] for prop in cbom["metadata"]["properties"]}
    assert json.loads(props["qci:scanVisibility"]) == visibility
    page = (out / "report.html").read_text()
    for item in ("Scan visibility", "listeners.tf:7", "var.policy", "deps.cdx.json", "Live endpoints and negotiated TLS"):
        assert item in page
