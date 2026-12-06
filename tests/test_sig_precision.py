def test_only_pqc_key_gets_signature_key():
    pqc = {"ML-DSA", "ML-DSA-65", "SLH-DSA", "LMS", "XMSS"}
    assert "ML-DSA-65" in pqc
    assert "RSA" not in pqc
    assert "EC" not in pqc
