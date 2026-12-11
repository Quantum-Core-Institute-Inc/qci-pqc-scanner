from datetime import date, timedelta
from qci_pqc.policy import evaluate_policy
from qci_pqc.models import Finding, QuantumStatus

def test_expired_exception_is_a_violation():
    past = (date.today() - timedelta(days=1)).isoformat()
    f = Finding(id="1", family="RSA", quantum_status=QuantumStatus.VULNERABLE,
                evidence_path="a.py", evidence_line=1, evidence_snippet="rsa")
    result = evaluate_policy([f], {"fail_on": ["vulnerable"]},
                             {"RSA|a.py|": {"expires": past, "owner": "x", "justification": "y"}})
    assert not result["passed"]
    assert any("expired" in v["reason"] for v in result["violations"])
