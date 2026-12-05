from qci_pqc.scanner import scan_path

def test_sha3_256_named(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.sha3_256(b'x')\n")
    hits = [h for h in scan_path(tmp_path) if h.family == "SHA3-256"]
    assert hits

def test_go_sha3(tmp_path):
    (tmp_path / "a.go").write_text("sha3.Sum256(payload)\n")
    hits = [h for h in scan_path(tmp_path) if h.family == "SHA3-256"]
    assert hits

def test_tea_delta(tmp_path):
    (tmp_path / "a.java").write_text("final int delta = 0x9E3779B9;\n")
    hits = [h for h in scan_path(tmp_path) if h.family == "TEA"]
    assert hits

def test_unrelated_delta_constant_is_not_tea(tmp_path):
    (tmp_path / "a.java").write_text("final int roundConstant = 0x9E3779B9;\n")
    hits = [h for h in scan_path(tmp_path) if h.family == "TEA"]
    assert not hits
