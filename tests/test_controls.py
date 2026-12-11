from qci_pqc.controls import control

def test_rsa_is_ir_8547():
    assert control("RSA") == "NIST IR 8547"

def test_sha1_is_800_131a():
    assert control("SHA-1") == "NIST SP 800-131A"

def test_pqc_has_none():
    assert control("ML-DSA") == ""
