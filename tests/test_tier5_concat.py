from qci_pqc.scanner import scan_path

def test_joined_literals(tmp_path):
    (tmp_path / "a.py").write_text('import hashlib\nhashlib.new("s" + "ha" + "1")\n')
    hits = [h for h in scan_path(tmp_path) if h.family == "SHA-1"]
    assert hits

def test_base64_stays_out(tmp_path):
    (tmp_path / "a.py").write_text('import base64\nbase64.b64decode("bWQ1")\n')
    hits = [h for h in scan_path(tmp_path) if h.family == "MD5"]
    assert not hits
