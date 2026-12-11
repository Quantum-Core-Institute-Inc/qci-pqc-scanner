"""An owner that is not a person.

A team or a system is a valid owner. Empty is unassigned.
"""


def owner_label(owner: str) -> str:
    """Return the owner, or unassigned."""
    return owner.strip() if owner and owner.strip() else "unassigned"
