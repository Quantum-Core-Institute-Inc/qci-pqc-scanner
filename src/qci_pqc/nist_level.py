"""The NIST quantum security level on a post-quantum family.

FIPS 203, 204, and 205. Level 1 is AES-128. Level 5 is AES-256.
"""

LEVEL = {
    "ML-KEM": 3,
    "ML-DSA": 3,
    "SLH-DSA": 3,
    "LMS": 5,
    "XMSS": 5,
}


def nist_level(family: str) -> int:
    """Return the level, or zero if the family has none."""
    return LEVEL.get(family, 0)
