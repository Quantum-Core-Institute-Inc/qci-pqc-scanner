"""Gate 2: closed families stay closed.

A change that drops one of these fails CI.
"""
from qci_pqc.scanner import scan_path

def test_sha384_stays(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.sha384(b'x')\n")
    assert any(h.family == "SHA-384" for h in scan_path(tmp_path))

def test_sha3_stays(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.sha3_256(b'x')\n")
    assert any(h.family == "SHA3-256" for h in scan_path(tmp_path))

def test_tea_needs_context(tmp_path):
    (tmp_path / "a.py").write_text("teaDelta = 0x9E3779B9\n")
    assert any(h.family == "TEA" for h in scan_path(tmp_path))

def test_lms_stays(tmp_path):
    (tmp_path / "a.py").write_text("lms_verify(sig, msg, pk)\n")
    assert any(h.family == "LMS" for h in scan_path(tmp_path))
