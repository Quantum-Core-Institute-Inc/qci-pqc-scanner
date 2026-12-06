import json

import pytest
from qci_pqc.models import Finding, QuantumStatus
from qci_pqc.compliance import export_tickets, ticket_readiness

def test_ticket_has_an_owner(tmp_path):
    f = Finding(id="x", evidence_path="pay/crypto.py", evidence_line=4, evidence_snippet="rsa",
                family="RSA", quantum_status=QuantumStatus.VULNERABLE, role="sign",
                source_scanner="qci", confidence=0.8)
    f.owner = "payments"
    f.system = "ledger"
    f.lifetime = "10y"
    n = export_tickets([f], tmp_path / "tickets.json")
    assert n == 1
    ticket = json.loads((tmp_path / "tickets.json").read_text())[0]
    assert ticket["owner"] == "payments"
    assert ticket["data_lifetime"] == "10y"


@pytest.mark.parametrize(("overrides", "missing"), [
    ({"owner": ""}, ["owner"]),
    ({"system": "   "}, ["system"]),
    ({"data_lifetime": ""}, ["data_lifetime"]),
    ({"owner": "", "system": "", "data_lifetime": ""}, ["owner", "system", "data_lifetime"]),
])
def test_incomplete_findings_are_pending_and_do_not_export(tmp_path, overrides, missing):
    fields = {"owner": "payments", "system": "ledger", "data_lifetime": "7 years", **overrides}
    finding = Finding("p", "pay/crypto.py", 1, "", "example", quantum_status=QuantumStatus.WEAK, **fields)
    assert ticket_readiness(finding) == {"ticket_status": "pending", "missing_ticket_fields": missing}
    target = tmp_path / "tickets.json"
    assert export_tickets([finding], target) == 0
    assert json.loads(target.read_text()) == []


def test_non_remediation_finding_is_not_applicable(tmp_path):
    finding = Finding(
        "safe", "pay/crypto.py", 1, "", "example",
        quantum_status=QuantumStatus.SAFE_SYMMETRIC, owner="payments", system="ledger", data_lifetime="7 years",
    )
    assert ticket_readiness(finding) == {"ticket_status": "not_applicable", "missing_ticket_fields": []}
    assert export_tickets([finding], tmp_path / "tickets.json") == 0
