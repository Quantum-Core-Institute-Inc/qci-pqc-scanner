from dataclasses import fields
import json

from click.testing import CliRunner
import pytest

from qci_pqc.cli import cli
from qci_pqc.models import Finding
from qci_pqc.ownership import Ownership, load_ownership


def test_load_structured_ownership(tmp_path):
    for app in ("services/billing", "services/settlement"):
        (tmp_path / app).mkdir(parents=True)
    metadata = tmp_path / "ownership.json"
    metadata.write_text(json.dumps({
        "defaults": {"system": "payments", "data_lifetime": "7 years"},
        "applications": {
            "services/billing": {"owner": "billing-team"},
            "services/settlement": {"owner": "settlement-team", "data_lifetime": None},
        },
    }))
    config = load_ownership(metadata, tmp_path)
    assert config.defaults == Ownership(system="payments", data_lifetime="7 years")
    assert config.applications == {
        "services/billing": Ownership(owner="billing-team"),
        "services/settlement": Ownership(owner="settlement-team"),
    }
    assert {"owner", "system", "data_lifetime"} <= {field.name for field in fields(Finding)}


@pytest.mark.parametrize(("raw", "error"), [
    ('["payments"]', "must be a JSON object"),
    ('{"owner": ["billing"]}', "metadata.owner"),
    ('{"defaults": {"lifetime": "7 years"}}', "unknown fields"),
    ('{"defaults": {"data_lifetime": "7y"}}', "positive duration"),
    ('{"defaults": {"data_lifetime": "0 years"}}', "positive duration"),
    ('{"owner": "billing", "applications": {}}', "Structured metadata"),
    ('{"applications": []}', "must be a JSON object keyed"),
    ('{"applications": {"/outside": {}}}', "normalized scan-relative"),
    ('{"applications": {"services/../billing": {}}}', "normalized scan-relative"),
    ('{"applications": {"./": {}}}', "normalized scan-relative"),
    ('{"applications": {"missing": {}}}', "not a directory in the scan"),
    ('{"defaults": {"owner": "one", "owner": "two"}}', "Duplicate metadata key"),
])
def test_invalid_ownership_metadata(tmp_path, raw, error):
    path = tmp_path / "ownership.json"
    path.write_text(raw)
    with pytest.raises(ValueError, match=error):
        load_ownership(path, tmp_path)


def test_ownership_reference_cannot_leave_the_scan(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "outside").symlink_to(tmp_path, target_is_directory=True)
    metadata = tmp_path / "ownership.json"
    metadata.write_text('{"applications": {"outside": {"owner": "team"}}}')
    with pytest.raises(ValueError, match="leaves the scan root"):
        load_ownership(metadata, root)


def test_scan_keeps_legacy_metadata_and_surfaces_validated_application_entries(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    service = project / "billing"
    service.mkdir()
    (service / "worker.py").write_text("import hashlib\n" + "hashlib." + "sha" + "1(b'x')\n")
    metadata = tmp_path / "ownership.json"
    args = ["scan", str(project), "--metadata", str(metadata), "--tickets", "--json"]
    runner = CliRunner()
    legacy = tmp_path / "legacy"
    metadata.write_text('{"owner":"payments","system":"ledger","data_lifetime":"10y"}')
    result = runner.invoke(cli, [*args, "--out", str(legacy)])
    assert result.exit_code == 0, result.output
    tickets = json.loads((legacy / "tickets.json").read_text())
    assert any(t["owner"] == "payments" and t["system"] == "ledger" and t["data_lifetime"] == "10y" for t in tickets)

    structured = tmp_path / "structured"
    metadata.write_text('{"defaults":{"owner":"default-team"}, "applications":{"billing":{"owner":"billing-team"}}}')
    result = runner.invoke(cli, [*args, "--out", str(structured)])
    assert result.exit_code == 0, result.output
    assert "Application ownership entries were validated" in result.stderr
    assert json.loads(result.stdout)["findings"]
    tickets = json.loads((structured / "tickets.json").read_text())
    assert {t["owner"] for t in tickets} == {"default-team"}


def test_scan_rejects_invalid_application_path_before_writing_reports(tmp_path):
    metadata = tmp_path / "ownership.json"
    metadata.write_text('{"applications": {"not-in-project": {}}}')
    output = tmp_path / "results"
    result = CliRunner().invoke(cli, ["scan", str(tmp_path), "--metadata", str(metadata), "--out", str(output)])
    assert result.exit_code == 2
    assert "Invalid value for --metadata" in result.output
    assert "not a directory in the scan" in result.output
    assert not output.exists()
