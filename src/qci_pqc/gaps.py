"""What the scan did not read."""


def gap_lines(skipped: list[dict]) -> list[str]:
    """One line per skip, with the reason."""
    lines = []
    for item in skipped:
        path = item.get("path", "")
        reason = item.get("reason", "skipped")
        lines.append(f"- {path}: {reason}")
    return lines or ["None."]
