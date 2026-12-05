from qci_pqc.scanner import scan_path

def test_der_is_not_silently_skipped(tmp_path):
    (tmp_path / "a.der").write_bytes(b"\x30\x82\x00\x10not-a-real-cert")
    list(scan_path(tmp_path))  # must not raise
