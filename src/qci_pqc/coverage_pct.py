"""Coverage as a number. Scanned over scanned plus skipped."""


def coverage_pct(scanned: int, skipped: int) -> int:
    """Return the percentage of files that were read."""
    total = scanned + skipped
    if total == 0:
        return 0
    return round(100 * scanned / total)
