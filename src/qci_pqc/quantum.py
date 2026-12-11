"""The quantum level on a finding.

Classical has none. Post-quantum has one.
"""

PQC = {"ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS"}


def quantum_level(family: str) -> str:
    """Return the level, or none."""
    if family in PQC:
        return "post-quantum"
    return "none"
