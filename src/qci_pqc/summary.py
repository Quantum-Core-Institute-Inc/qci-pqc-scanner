"""One page for a board. Counts, the nearest deadline, what is unassigned."""
from .deadlines import deadline


def one_page(findings) -> str:
    vulnerable = [f for f in findings if f.quantum_status.value in ("vulnerable", "weak")]
    unassigned = [f for f in findings if not getattr(f, "owner", "")]
    dated = [(deadline(f.family), f) for f in vulnerable if deadline(f.family)]
    nearest = min((d for d, _ in dated), default="none")
    lines = [
        "# Crypto inventory summary",
        "",
        f"Vulnerable or weak findings: {len(vulnerable)}",
        f"Nearest deadline: {nearest}",
        f"Unassigned: {len(unassigned)}",
        "",
        "This is a count, not an assessment.",
    ]
    return "\n".join(lines) + "\n"
