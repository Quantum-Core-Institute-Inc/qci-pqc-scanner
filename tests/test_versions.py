def test_missing_version_is_unknown():
    from qci_pqc.deps import _ver
    class M:
        def groups(self):
            return (None, None)
    assert _ver(M()) == "unknown"
