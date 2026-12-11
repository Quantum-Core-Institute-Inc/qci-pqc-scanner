"""Prove a finding is gone.

A finding in the baseline and not in the scan is remediated.
"""


def remediated(baseline: set[str], current: set[str]) -> list[str]:
    """Return the ids that were present and are not."""
    return sorted(baseline - current)
