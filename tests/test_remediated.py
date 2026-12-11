from qci_pqc.remediated import remediated

def test_gone_is_named():
    assert remediated({"a", "b"}, {"a"}) == ["b"]

def test_still_present_is_not():
    assert remediated({"a"}, {"a"}) == []
