"""Effort from the change type.

Config is a day. Source is a project. Artifact is a rebuild.
"""

DAYS = {"config": 1, "source": 30, "artifact": 14}


def effort_days(change: str) -> int:
    """Return the days, or zero if the change type is unknown."""
    return DAYS.get(change, 0)
