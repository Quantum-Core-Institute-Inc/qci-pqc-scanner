from qci_pqc.diff import scan_diff

class F:
    def __init__(self, family, path):
        self.family = family
        self.evidence_path = path

def test_diff_names_new_and_resolved():
    current = [F("RSA", "a.py"), F("AES", "b.py")]
    previous = [F("RSA", "a.py"), F("MD5", "c.py")]
    got = scan_diff(current, previous)
    assert got["new"] == ["AES|b.py"]
    assert got["resolved"] == ["MD5|c.py"]
    assert got["unchanged"] == ["RSA|a.py"]
