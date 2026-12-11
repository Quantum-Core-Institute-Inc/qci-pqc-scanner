"""Flag a certificate that expires within 90 days."""
from datetime import date, timedelta


def expires_soon(not_after: str, within_days: int = 90) -> bool:
    """True if the date is within the window, or already past."""
    if not not_after:
        return False
    try:
        expiry = date.fromisoformat(not_after[:10])
    except ValueError:
        return False
    return expiry <= date.today() + timedelta(days=within_days)
