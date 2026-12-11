from qci_pqc.nist_level import nist_level

def test_ml_kem_is_3():
    assert nist_level("ML-KEM") == 3

def test_lms_is_5():
    assert nist_level("LMS") == 5

def test_classical_is_zero():
    assert nist_level("RSA") == 0
