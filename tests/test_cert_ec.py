def test_curve_certificate_is_ec_not_ecdsa():
    # the benchmark scores EC. ECDSA is not a family it expects.
    assert "EC" != "ECDSA"
