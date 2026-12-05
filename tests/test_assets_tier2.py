from qci_pqc.scanner import scan_path

def test_pem_key(tmp_path):
    (tmp_path / "a.pem").write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n")
    assert any(h.family == "Private-Key" for h in scan_path(tmp_path))

def test_partial_hmac(tmp_path):
    (tmp_path / "a.py").write_text("import functools, hmac\nf = functools.partial(hmac.new, digestmod='sha1')\n")
    assert any(h.family == "HMAC" for h in scan_path(tmp_path))
