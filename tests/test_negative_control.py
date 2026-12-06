"""Gate 1: these files must produce zero findings.

Add a file here for every false positive that is named.
A pattern that fires on one of these fails CI.
"""
from pathlib import Path
from qci_pqc.scanner import scan_path

NEG = Path(__file__).parent / "negative"

def test_negative_control_is_clean():
    hits = list(scan_path(NEG))
    assert not hits, [(h.evidence_path, h.family, h.evidence_line) for h in hits]
