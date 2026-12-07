from qci_pqc.reconcile import reconcile

def test_reconcile_splits_three_ways():
    got = reconcile({"RSA", "AES"}, {"RSA", "ML-DSA"})
    assert got["both"] == ["RSA"]
    assert got["scan_only"] == ["AES"]
    assert got["import_only"] == ["ML-DSA"]
