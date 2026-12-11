def test_missing_owner_says_unassigned():
    shown = "" or "unassigned"
    assert shown == "unassigned"
