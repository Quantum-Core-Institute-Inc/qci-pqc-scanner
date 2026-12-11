from qci_pqc.summary import one_page
from qci_pqc.models import Finding, QuantumStatus

def test_summary_counts_and_names_the_deadline():
    findings = [
        Finding(id="1", family="RSA", quantum_status=QuantumStatus.VULNERABLE,
                evidence_path="a.py", evidence_line=1, evidence_snippet="r"),
    ]
    page = one_page(findings)
    assert "Vulnerable or weak findings: 1" in page
    assert "Nearest deadline: 2030" in page
    assert "Unassigned: 1" in page
