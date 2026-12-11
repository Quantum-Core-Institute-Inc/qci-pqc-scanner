from datetime import date, timedelta
from qci_pqc.expiry import expires_soon

def test_inside_window_is_flagged():
    soon = (date.today() + timedelta(days=30)).isoformat()
    assert expires_soon(soon)

def test_far_future_is_not():
    later = (date.today() + timedelta(days=200)).isoformat()
    assert not expires_soon(later)

def test_empty_is_not():
    assert not expires_soon("")
