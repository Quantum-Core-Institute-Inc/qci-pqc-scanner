from qci_pqc.effort import effort_days

def test_config_is_a_day():
    assert effort_days("config") == 1

def test_source_is_a_project():
    assert effort_days("source") == 30

def test_unknown_is_zero():
    assert effort_days("other") == 0
