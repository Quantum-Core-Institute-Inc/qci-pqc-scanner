from qci_pqc.quantum import quantum_level

def test_classical_is_none():
    assert quantum_level("RSA") == "none"

def test_pqc_is_named():
    assert quantum_level("ML-DSA") == "post-quantum"
