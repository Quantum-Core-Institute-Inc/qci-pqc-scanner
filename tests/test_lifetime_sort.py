from qci_pqc.report import _harvest_rank

class F:
    def __init__(self, lifetime, role):
        self.data_lifetime = lifetime
        self.role = role

def test_longer_lifetime_ranks_first():
    long = F("10 years", "sign")
    short = F("30 days", "sign")
    assert _harvest_rank(long) < _harvest_rank(short)

def test_key_exchange_ranks_above_signature():
    kex = F("7 years", "kem")
    sig = F("7 years", "sign")
    assert _harvest_rank(kex) < _harvest_rank(sig)

def test_empty_lifetime_ranks_last():
    none = F("", "kem")
    some = F("1 year", "sign")
    assert _harvest_rank(some) < _harvest_rank(none)
