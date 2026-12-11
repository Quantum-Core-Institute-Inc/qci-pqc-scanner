"""What changed since the last scan."""


def _key(f) -> str:
    return f"{getattr(f, 'family', '')}|{getattr(f, 'evidence_path', '')}"


def scan_diff(current, previous) -> dict:
    """New and resolved findings, matched on family and path."""
    cur = {_key(f): f for f in current}
    prev = {_key(f): f for f in previous}
    return {
        "new": sorted(cur.keys() - prev.keys()),
        "resolved": sorted(prev.keys() - cur.keys()),
        "unchanged": sorted(cur.keys() & prev.keys()),
    }
