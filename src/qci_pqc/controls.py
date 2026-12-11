"""Map a family to the NIST control it relates to.

IR 8547 for the transition. SP 800-131A for what is disallowed.
"""

IR_8547 = {"RSA", "DSA", "DH", "ECDSA", "ECDH", "EC", "Ed25519", "X25519"}
SP_800_131A = {"MD5", "SHA-1", "DES", "3DES", "RC4"}


def control(family: str) -> str:
    """Return the control, or empty if the family has none."""
    if family in IR_8547:
        return "NIST IR 8547"
    if family in SP_800_131A:
        return "NIST SP 800-131A"
    return ""
