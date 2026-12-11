from qci_pqc.owner import owner_label

def test_person_is_kept():
    assert owner_label("Ada") == "Ada"

def test_team_is_kept():
    assert owner_label("platform-team") == "platform-team"

def test_empty_is_unassigned():
    assert owner_label("") == "unassigned"
    assert owner_label("   ") == "unassigned"
