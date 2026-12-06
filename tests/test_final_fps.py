from qci_pqc.scanner import scan_path

def test_log_line_is_not_a_finding(tmp_path):
    (tmp_path / "a.py").write_text('log.warning("DSA signing keys revoked")\n')
    assert not any(h.family == "DSA" for h in scan_path(tmp_path))

def test_sha3_in_a_log_is_not_a_finding(tmp_path):
    (tmp_path / "a.py").write_text('log.warning("SHA3-256 checksums in the export")\n')
    assert not any(h.family == "SHA3-256" for h in scan_path(tmp_path))

def test_getattr_hashes_is_not_hmac(tmp_path):
    (tmp_path / "a.py").write_text('h = hashes.Hash(getattr(hashes, "SHA1")())\n')
    assert not any(h.family == "HMAC" for h in scan_path(tmp_path))

def test_go_log_printf_is_not_a_finding(tmp_path):
    (tmp_path / "a.go").write_text('log.Printf("SHA3-256 checksums in the export")\n')
    assert not any(h.family == "SHA3-256" for h in scan_path(tmp_path))

def test_log_with_a_real_call_still_counts(tmp_path):
    (tmp_path / "a.py").write_text('log.warning("hash %s", hashlib.sha256(b"x").hexdigest())\n')
    assert any(h.family == "SHA-256" for h in scan_path(tmp_path))
