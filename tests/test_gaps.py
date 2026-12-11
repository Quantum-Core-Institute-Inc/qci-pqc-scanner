from qci_pqc.gaps import gap_lines

def test_skips_are_named():
    lines = gap_lines([{"path": "a.bin", "reason": "binary"}])
    assert lines == ["- a.bin: binary"]

def test_empty_says_none():
    assert gap_lines([]) == ["None."]
