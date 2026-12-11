from qci_pqc.coverage_pct import coverage_pct

def test_full_is_100():
    assert coverage_pct(10, 0) == 100

def test_half_is_50():
    assert coverage_pct(5, 5) == 50

def test_empty_is_0():
    assert coverage_pct(0, 0) == 0
