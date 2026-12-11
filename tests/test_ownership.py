from dataclasses import fields
import html
import json
import re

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


def test_scan_keeps_legacy_metadata_and_uses_application_entries(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    service = project / "billing"
    service.mkdir()
    (service / "pyproject.toml").write_text("[project]\nname = \"billing\"\n")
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
    old_findings = json.loads((legacy / "findings.json").read_text())
    assert any(f["ownership_sources"] == {
        "owner": "/owner", "system": "/system", "data_lifetime": "/data_lifetime",
    } for f in old_findings)

    structured = tmp_path / "structured"
    metadata.write_text('{"defaults":{"owner":"default-team","system":"ledger","data_lifetime":"7 years"}, "applications":{"billing":{"owner":"billing-team"}}}')
    result = runner.invoke(cli, [*args, "--out", str(structured)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["findings"]
    tickets = json.loads((structured / "tickets.json").read_text())
    assert {t["owner"] for t in tickets} == {"billing-team"}


def test_scan_rejects_invalid_application_path_before_writing_reports(tmp_path):
    metadata = tmp_path / "ownership.json"
    metadata.write_text('{"applications": {"not-in-project": {}}}')
    output = tmp_path / "results"
    result = CliRunner().invoke(cli, ["scan", str(tmp_path), "--metadata", str(metadata), "--out", str(output)])
    assert result.exit_code == 2
    assert "Invalid value for --metadata" in result.output
    assert "not a directory in the scan" in result.output
    assert not output.exists()


def test_scan_resolves_each_field_on_the_exact_application_boundary(tmp_path):
    project = tmp_path / "project"
    for app in ("services/billing", "services/settlement~core", "services/unassigned"):
        service = project / app
        service.mkdir(parents=True)
        (service / "pyproject.toml").write_text(f"[project]\nname = {service.name!r}\n")
        (service / "worker.py").write_text("import hashlib\n" + "hashlib." + "sha" + "1(b'x')\n")
    (project / "shared.py").write_text("import hashlib\n" + "hashlib." + "sha" + "1(b'y')\n")
    (project / "strong.py").write_text("import hashlib\n" + "hashlib." + "sha" + "256(b'y')\n")
    (project / "services/billing/requirements.txt").write_text("cryptography==48.0.0\n")

    metadata = tmp_path / "ownership.json"
    metadata.write_text(json.dumps({
        "defaults": {"system": "payments"},
        "applications": {
            "services/billing": {"owner": "billing-team", "data_lifetime": "7 years"},
            "services/settlement~core": {"owner": "settlement <core>", "system": "ledger", "data_lifetime": "30 days"},
            "services/unassigned": {"data_lifetime": None},
        },
    }))
    out = tmp_path / "results"
    result = CliRunner().invoke(cli, ["scan", str(project), "--metadata", str(metadata), "--out", str(out), "--tickets", "--json"])
    assert result.exit_code == 0, result.output
    findings = json.loads((out / "findings.json").read_text())
    workers = {row["app_path"]: row for row in findings if row["path"].endswith("/worker.py")}
    billing = workers["services/billing"]
    assert (billing["owner"], billing["system"], billing["data_lifetime"]) == ("billing-team", "payments", "7 years")
    assert billing["ownership_sources"] == {
        "owner": "/applications/services~1billing/owner",
        "system": "/defaults/system",
        "data_lifetime": "/applications/services~1billing/data_lifetime",
    }
    settlement = workers["services/settlement~core"]
    assert (settlement["owner"], settlement["system"], settlement["data_lifetime"]) == ("settlement <core>", "ledger", "30 days")
    assert settlement["ownership_sources"]["owner"] == "/applications/services~1settlement~0core/owner"

    shared = next(row for row in findings if row["path"] == "shared.py")
    assert shared["app_path"] == "."
    for row in (workers["services/unassigned"], shared):
        assert (row["owner"], row["system"], row["data_lifetime"]) == (None, "payments", None)
        assert row["ownership_sources"] == {"owner": None, "system": "/defaults/system", "data_lifetime": None}

    bom = json.loads((out / "cbom.json").read_text())
    all_properties = [
        {prop["name"]: prop["value"] for prop in component.get("properties", [])}
        for component in bom["components"]
    ]
    finding_ids = [f["id"] for f in findings]
    assert len(set(finding_ids)) == len(finding_ids)
    by_id = {props["qci:findingId"]: props for props in all_properties if "qci:findingId" in props}
    assert set(by_id) == set(finding_ids)
    report = (out / "report.html").read_text()
    rows = re.findall(r'<tr[^>]*>(.*?)</tr>', report, re.DOTALL)
    finding_rows = {
        match[1]: row for row in rows if (match := re.match(r"\s*<td>([^<]+)</td>", row))
    }
    names = {"owner": "owner", "system": "system", "data_lifetime": "dataLifetime"}
    for finding in findings:
        properties = by_id[finding["id"]]
        markup = finding_rows[html.escape(finding["id"])]
        for field, name in names.items():
            assert properties[f"qci:{name}"] == (finding[field] or "")
            source = finding["ownership_sources"][field]
            assert properties.get(f"qci:{name}Source") == source
            value = html.escape(finding[field] or "unassigned")
            if source:
                assert f'<td title="{html.escape(source)}">{value}</td>' in markup
            else:
                assert f"<td>{value}</td>" in markup

        assert properties["qci:ticketStatus"] == finding["ticket_status"]
        assert properties["qci:missingTicketFields"] == ",".join(finding["missing_ticket_fields"])
        status = finding["ticket_status"].replace("_", " ").capitalize()
        if finding["missing_ticket_fields"]:
            status += " · Missing " + ", ".join(field.replace("_", " ") for field in finding["missing_ticket_fields"])
        assert f"<td>{status}</td>" in markup

    assert any(f["ticket_status"] == "not_applicable" for f in findings if f["path"] == "strong.py")
    assert any(f["ticket_status"] == "ready" for f in findings if f["path"].endswith("/requirements.txt"))

    tickets = json.loads((out / "tickets.json").read_text())
    assert {ticket["owner"] for ticket in tickets} == {"billing-team", "settlement <core>"}
    ready = {
        (f"{f['path']}:{f['line']}", f["owner"], f["system"], f["data_lifetime"])
        for f in findings if f["ticket_status"] == "ready"
    }
    assert {(t["location"], t["owner"], t["system"], t["data_lifetime"]) for t in tickets} == ready
    assert len(tickets) == len(ready)
    for row in (billing, settlement):
        assert row["ticket_status"] == "ready"
        assert row["missing_ticket_fields"] == []
    for row in (workers["services/unassigned"], shared):
        assert row["ticket_status"] == "pending"
        assert row["missing_ticket_fields"] == ["owner", "data_lifetime"]

    summary = json.loads(result.stdout)
    assert summary["tickets"] == {
        "exported": len(tickets),
        "pending": sum(row["ticket_status"] == "pending" for row in findings),
    }
    assert summary["tickets"]["pending"] > 0
    assert summary["outputs"]["tickets"] == str(out / "tickets.json")
