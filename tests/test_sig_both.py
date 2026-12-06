def test_signature_names_both():
    low = "sha256WithRSAEncryption".lower()
    assert "sha256" in low and "rsa" in low

def test_ecdsa_signature_names_both():
    low = "ecdsa-with-SHA384".lower()
    assert "sha384" in low and "ecdsa" in low
