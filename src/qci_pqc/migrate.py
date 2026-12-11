"""Name what replaces a classical algorithm.

NIST IR 8547 and the FIPS 203/204/205 standards.
"""

PATH = {
    "RSA": "ML-KEM-768 or ML-DSA-65",
    "DSA": "ML-DSA-65",
    "DH": "ML-KEM-768",
    "ECDSA": "ML-DSA-65",
    "ECDH": "ML-KEM-768",
    "EC": "ML-DSA-65 or ML-KEM-768",
    "Ed25519": "ML-DSA-65",
    "X25519": "ML-KEM-768",
}


def migration_path(family: str) -> str:
    """Return the replacement, or empty if the family has none."""
    return PATH.get(family, "")
