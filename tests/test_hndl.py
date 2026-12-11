from qci_pqc.hndl import exposed

def test_past_deadline_is_exposed():
    assert exposed(20, 2030)

def test_before_deadline_is_not():
    assert not exposed(2, 2030)

def test_zero_is_not():
    assert not exposed(0, 2030)
