from qci_pqc.migrate import migration_path

def test_rsa_has_a_path():
    assert "ML-KEM" in migration_path("RSA")

def test_ecdsa_has_a_path():
    assert "ML-DSA" in migration_path("ECDSA")

def test_pqc_has_none():
    assert migration_path("ML-DSA") == ""
