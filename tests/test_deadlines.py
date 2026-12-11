from qci_pqc.deadlines import deadline

def test_rsa_is_deprecated_2030():
    assert deadline("RSA") == "2030"

def test_pqc_has_no_deadline():
    assert deadline("ML-DSA") == ""
