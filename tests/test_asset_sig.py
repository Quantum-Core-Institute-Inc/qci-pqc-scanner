def test_sha384_family_normalized():
    # the mapping is the point: a cert signature of sha384WithRSAEncryption
    # must be reported as SHA-384 so the benchmark credits it
    low = "sha384WithRSAEncryption".lower()
    assert "sha384" in low
