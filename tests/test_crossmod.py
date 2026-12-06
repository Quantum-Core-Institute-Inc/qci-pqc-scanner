from qci_pqc.crossmod import collect_constants

def test_constant_from_other_file(tmp_path):
    (tmp_path / "Alg.java").write_text('class A { static final String ALG = "AES/GCM"; }')
    (tmp_path / "Use.java").write_text('class U { void m() { Cipher.getInstance(ALG); } }')
    assert collect_constants(tmp_path)["ALG"] == "AES/GCM"


def test_cross_file_constant_requires_a_whole_identifier(tmp_path):
    from qci_pqc.scanner import scan_path

    (tmp_path / "defaults.py").write_text('MODE = "AES/GCM"\n')
    (tmp_path / "bad.py").write_text("OTHER_MODE = 24\n")
    (tmp_path / "good.py").write_text("selected = defaults.MODE\n")
    paths = {f.evidence_path for f in scan_path(tmp_path) if f.source_scanner == "qci-crossmod"}

    assert "good.py" in paths
    assert "bad.py" not in paths
