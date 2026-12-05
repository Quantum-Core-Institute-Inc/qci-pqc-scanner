from qci_pqc.scanner import scan_path

def test_openssl_sha3(tmp_path):
    (tmp_path / "a.c").write_text("EVP_sha3_256()\n")
    assert any(h.family == "SHA3-256" for h in scan_path(tmp_path))

def test_csharp_sha3(tmp_path):
    (tmp_path / "a.cs").write_text("SHA3_256.HashData(data);\n")
    assert any(h.family == "SHA3-256" for h in scan_path(tmp_path))

def test_js_sha3(tmp_path):
    (tmp_path / "a.js").write_text('createHash("sha3-256")\n')
    assert any(h.family == "SHA3-256" for h in scan_path(tmp_path))
