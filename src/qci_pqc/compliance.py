"""Baseline, ignore, history, and evidence helpers for compliance workflows."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from .infrastructure_evidence import tls_policy_details
from .models import Finding, QuantumStatus
from .ownership import ownership_values


def load_ignore(path: Path | None) -> set[str]:
    """Load ignore keys (family|filename|line or family|filename)."""
    if not path or not path.exists():
        return set()
    keys = set()
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            keys.add(line)
    return keys


def finding_key(f: Finding) -> str:
    return f"{f.family}|{Path(f.evidence_path).name}|{f.evidence_line or 0}"


def apply_ignore(findings: list[Finding], ignore: set[str]) -> tuple[list[Finding], list[Finding]]:
    kept, ignored = [], []
    for f in findings:
        key = finding_key(f)
        short = f"{f.family}|{Path(f.evidence_path).name}"
        if key in ignore or short in ignore:
            ignored.append(f)
        else:
            kept.append(f)
    return kept, ignored


def save_baseline(findings: list[Finding], path: Path):
    data = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "keys": [finding_key(f) for f in findings],
    }
    path.write_text(json.dumps(data, indent=2))


def load_baseline(path: Path | None) -> set[str]:
    if not path or not path.exists():
        return set()
    data = json.loads(path.read_text())
    return set(data.get("keys", []))


def diff_baseline(findings: list[Finding], baseline: set[str]) -> dict:
    current = {finding_key(f) for f in findings}
    return {
        "new": sorted(current - baseline),
        "resolved": sorted(baseline - current),
        "unchanged": sorted(current & baseline),
    }


def ruleset_hash() -> str:
    """SHA-256 of the internal pattern definitions and Semgrep rules."""
    from .scanner import PATTERNS
    import hashlib
    payload = json.dumps(
        [(p[0], p[1], p[2].value if hasattr(p[2], "value") else str(p[2]), p[3], p[4]) for p in PATTERNS],
        sort_keys=True,
    )
    rules_path = Path(__file__).parent / "rules" / "crypto.yml"
    if rules_path.exists():
        payload += rules_path.read_text()
    return hashlib.sha256(payload.encode()).hexdigest()[:16]


def evidence_manifest(out_dir: Path, inv_summary: dict, reproducible: bool = False, policy: dict | None = None, revision: str = "", written: list[str] | None = None) -> dict:
    """Create an evidence manifest with file hashes and ruleset identity."""
    from . import __version__
    names = written or ["report.html", "cbom.json", "results.sarif", "findings.json", "scan-coverage.json"]
    files = {}
    for name in names:
        fp = out_dir / name
        if fp.exists():
            h = hashlib.sha256(fp.read_bytes()).hexdigest()
            files[name] = {"sha256": h, "size": fp.stat().st_size}
    manifest = {
        "generated": None if reproducible else datetime.now(timezone.utc).isoformat(),
        "scanner_version": __version__,
        "scanner_build": __version__,
        "input_revision": revision,
        "ruleset_hash": ruleset_hash(),
        "reproducible": reproducible,
        "policy": policy or {},
        "summary": inv_summary,
        "files": files,
    }
    (out_dir / "evidence-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True))
    return manifest


def ticket_readiness(finding: Finding) -> dict:
    """Return the remediation ticket status and any missing ownership fields."""
    if finding.quantum_status not in (QuantumStatus.VULNERABLE, QuantumStatus.WEAK):
        return {"ticket_status": "not_applicable", "missing_ticket_fields": []}
    missing = [field for field, value in ownership_values(finding).items() if value is None]
    return {
        "ticket_status": "pending" if missing else "ready",
        "missing_ticket_fields": missing,
    }


def finding_remediation(finding: Finding) -> dict:
    """Share ownership, provenance, and ticket readiness across finding reports."""
    values = ownership_values(finding)
    return {
        **values,
        "ownership_sources": {
            field: finding.ownership_sources.get(field) if value is not None else None
            for field, value in values.items()
        },
        **ticket_readiness(finding),
    }


def export_tickets(findings: list[Finding], path: Path):
    """Export only ready remediation tickets for Jira/ServiceNow-style import."""
    tickets = []
    for f in findings:
        if ticket_readiness(f)["ticket_status"] != "ready":
            continue
        description = [
            f.recommendation or f.notes,
            f"Location: {f.evidence_path}:{f.evidence_line}",
        ]
        subject = Path(f.evidence_path).name
        if policy := f.tls_policy:
            subject = policy.resource
            description.extend([f"Finding {f.id}", *tls_policy_details(policy)])
        description.append(f"Timeline: {'; '.join(f.timeline_flags)}")
        tickets.append({
            "summary": f"PQC: {f.family} ({f.quantum_status.value}) in {subject}",
            "description": "\n".join(description),
            "priority": "High" if f.quantum_status.value == "vulnerable" else "Medium",
            "labels": ["pqc", f.quantum_status.value, f.family.lower()],
            "location": f"{f.evidence_path}:{f.evidence_line}",
            **ownership_values(f),
        })
    path.write_text(json.dumps(tickets, indent=2))
    return len(tickets)
