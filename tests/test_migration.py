from qci_pqc.report import to_migration
from qci_pqc.models import Inventory, Finding, QuantumStatus

def test_migration_splits_by_status():
    inv = Inventory(project="test", findings=[
        Finding(id="1", family="RSA", quantum_status=QuantumStatus.VULNERABLE, evidence_path="a.py", evidence_line=1, evidence_snippet="rsa", role="sign"),
        Finding(id="2", family="X25519MLKEM768", quantum_status=QuantumStatus.HYBRID, evidence_path="b.conf", evidence_line=2, evidence_snippet="hybrid", role="kem"),
    ])
    md = to_migration(inv)
    assert "## Classical (1)" in md
    assert "## Hybrid (1)" in md
    assert "RSA [sign]" in md
    assert "X25519MLKEM768 [kem]" in md
