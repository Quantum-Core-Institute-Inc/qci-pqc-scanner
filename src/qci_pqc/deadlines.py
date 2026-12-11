"""NIST transition deadlines by family.

RSA and elliptic curve are deprecated after 2030 and disallowed after 2035.
Source: NIST IR 8547.
"""

DEPRECATED = {
    "RSA": "2030",
    "DSA": "2030",
    "DH": "2030",
    "ECDSA": "2030",
    "ECDH": "2030",
    "EC": "2030",
    "Ed25519": "2030",
    "X25519": "2030",
}
DISALLOWED = "2035"


def deadline(family: str) -> str:
    """Return the deprecation year, or empty if the family has none."""
    return DEPRECATED.get(family, "")
