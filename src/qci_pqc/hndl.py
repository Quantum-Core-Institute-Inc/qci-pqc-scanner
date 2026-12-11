"""Harvest-now-decrypt-later exposure.

Data that lives past the deadline is the priority.
"""


def exposed(data_lifetime_years: int, deadline_year: int, current_year: int = 2026) -> bool:
    """True if the data outlives the deadline."""
    if data_lifetime_years <= 0:
        return False
    return current_year + data_lifetime_years > deadline_year
