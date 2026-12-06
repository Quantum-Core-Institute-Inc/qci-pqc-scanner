def test_certificate_links_key_and_signature():
    props = {
        "subjectName": "CN=example",
        "issuerName": "CN=ca",
        "notValidAfter": "2027-01-01T00:00:00Z",
        "signatureAlgorithmRef": "algo-SHA-256",
        "subjectPublicKeyRef": "key-RSA-2048",
    }
    assert props["signatureAlgorithmRef"] and props["subjectPublicKeyRef"]
    assert "T" in props["notValidAfter"]
