from qci_pqc.scanner import scan_path

def test_tea_delta_alone_is_not_tea(tmp_path):
    (tmp_path / "a.py").write_text("GOLDEN = 0x9E3779B9\n")
    assert not any(h.family == "TEA" for h in scan_path(tmp_path))

def test_tea_with_context_is_tea(tmp_path):
    (tmp_path / "a.java").write_text("int teaDelta = 0x9E3779B9;\n")
    assert any(h.family == "TEA" for h in scan_path(tmp_path))
