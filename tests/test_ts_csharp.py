from qci_pqc.scanner import scan_path

def test_ts_aes(tmp_path):
    (tmp_path / "a.ts").write_text('createCipheriv("aes-256-cbc", key, iv)\n')
    assert any(h.family == "AES" for h in scan_path(tmp_path))

def test_csharp_sha384(tmp_path):
    (tmp_path / "a.cs").write_text("SHA384.Create();\n")
    assert any(h.family == "SHA-384" for h in scan_path(tmp_path))

def test_csharp_tripledes(tmp_path):
    (tmp_path / "a.cs").write_text("TripleDES.Create();\n")
    assert any(h.family == "3DES" for h in scan_path(tmp_path))
