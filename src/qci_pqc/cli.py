"""CLI entry point for the QCI crypto inventory."""

import json
import sys
from pathlib import Path

import click

from dataclasses import asdict

from . import __version__
from .models import Inventory
from .ownership import assign_ownership, load_ownership
from .report import write_reports
from .adapters import get_adapter
from .dedupe import deduplicate
from .enrich import enrich_findings
from .compliance import (
    apply_ignore, diff_baseline, evidence_manifest, export_tickets, finding_remediation,
    load_baseline, load_ignore, save_baseline as write_baseline,
)
from .calibrate import calibrate as run_calibrate
from .scoring import compute_readiness, score_scanner
from .scoresplit import split_scores
from .graph import link
from .supplied_sbom import load as load_supplied_sboms
from .coverage import inspected, reset as reset_coverage, skip, summary as coverage_summary
from .policy import evaluate_policy, load_accepted_risks, load_policy
from .reconcile import reconcile


@click.group()
@click.version_option(__version__)
def cli():
    """QCI crypto inventory. Source, config, and artifacts. Exports a CycloneDX CBOM."""
    pass


@cli.command()
@click.option("--host", default="127.0.0.1", help="Bind address (default localhost)")
@click.option("--port", default=8080, type=int, help="Port")
@click.option("--out", default="qci-pqc-web-out", help="Output directory for web scans")
def serve(host: str, port: int, out: str):
    """Start the local web UI (same engine as the CLI)."""
    from .web import serve as run_serve
    run_serve(host=host, port=port, out=out)


@cli.command()
@click.argument("path", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--out", "-o", default="qci-pqc-out", help="Output directory")
@click.option("--adapter", "-a", default="internal", help="Scanner adapter (internal, cryptoscan, qscan, semgrep, or comma-separated list)")
@click.option("--fail-on", type=click.Choice(["vulnerable", "weak", "none"]), default="none",
              help="Exit with code 1 if findings of this severity exist")
@click.option("--no-dedupe", is_flag=True, help="Disable deduplication")
@click.option("--ignore", type=click.Path(path_type=Path), help="Ignore file (family|file|line)")
@click.option("--baseline", type=click.Path(path_type=Path), help="Baseline JSON for diff")
@click.option("--save-baseline", type=click.Path(path_type=Path), help="Write current findings as baseline")
@click.option("--tickets", is_flag=True, help="Export ready remediation tickets to JSON")
@click.option("--sbom", "sbom_inputs", multiple=True,
              type=(str, click.Path(exists=True, dir_okay=False, path_type=Path)),
              help="Supply CycloneDX JSON for one scan-relative application directory (repeatable).")
@click.option("--supplier-cbom", type=click.Path(path_type=Path), help="Supplier CycloneDX CBOM to reconcile")
@click.option("--metadata", type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="Ownership metadata JSON (owner, system, data_lifetime)")
@click.option("--calibrate", is_flag=True, help="Print precision/recall metrics and exit (no full report)")
@click.option("--verbose", "-v", is_flag=True, help="Print each finding and extra details")
@click.option("--json", "json_out", is_flag=True, help="Print summary as JSON to stdout")
@click.option("--reproducible", is_flag=True, help="Stable output: no timestamps, sorted findings, content-addressed IDs")
@click.option("--policy", type=click.Path(path_type=Path), help="Policy JSON (fail_on, require_acceptance_for)")
@click.option("--accepted-risks", type=click.Path(path_type=Path), help="Accepted-risk JSON with justifications")
def scan(path: Path, out: str, adapter: str, fail_on: str, no_dedupe: bool,
         ignore: Path, baseline: Path, save_baseline: Path, tickets: bool, supplier_cbom: Path,
         metadata: Path, sbom_inputs: tuple[tuple[str, Path], ...],
         calibrate: bool, verbose: bool, json_out: bool, reproducible: bool,
         policy: Path, accepted_risks: Path):
    """Scan a directory for cryptographic usage and produce readiness reports."""
    def status(message):
        click.echo(message, err=json_out)

    ownership = None
    if metadata is not None:
        try:
            ownership = load_ownership(metadata, path)
        except (OSError, ValueError) as exc:
            raise click.BadParameter(str(exc), param_hint="--metadata") from exc

    try:
        supplied_sboms = load_supplied_sboms(sbom_inputs, path) if sbom_inputs else None
    except (OSError, ValueError) as exc:
        raise click.BadParameter(str(exc), param_hint="--sbom") from exc

    adapters = [a.strip() for a in adapter.split(",") if a.strip()]
    status(f"Scanning {path} with adapter(s): {', '.join(adapters)} ...")

    all_findings = []
    scanners_used = []
    skipped_adapters = []
    reset_coverage()

    for name in adapters:
        try:
            scanner = get_adapter(name)
            if not scanner.available():
                click.echo(f"Adapter '{name}' not available, skipping.", err=True)
                skipped_adapters.append((name, "adapter not available"))
                continue
            findings = scanner.scan(path)
            all_findings.extend(findings)
            scanners_used.append(scanner.name)
            status(f"  {scanner.name}: {len(findings)} raw findings")
            if verbose:
                for f in findings:
                    status(f"    [{f.quantum_status.value:12}] {f.family:16} {f.evidence_path}:{f.evidence_line}")
        except Exception as e:
            click.echo(f"Adapter '{name}' failed: {e}", err=True)
            skipped_adapters.append((name, f"adapter failed: {e}"))

    if not all_findings and not scanners_used:
        # full fallback
        click.echo("No adapters succeeded. Falling back to internal.", err=True)
        scanner = get_adapter("internal")
        all_findings = scanner.scan(path)
        scanners_used = [scanner.name]

    for name, reason in skipped_adapters:
        skip(name, reason, layer="external_adapters")
    for name in scanners_used:
        if name != "qci-pattern":
            inspected("external_adapters", name)
    for scope, _ in sbom_inputs:
        inspected("supplied_sboms", scope)

    if not no_dedupe:
        before = len(all_findings)
        all_findings = deduplicate(all_findings)
        status(f"Deduplicated: {before} → {len(all_findings)} findings")
    parts = split_scores(all_findings)
    status(f"Source findings: {parts['source']['count']}")
    status(f"Artifact findings: {parts['artifact']['count']} ({parts['artifact']['with_parameter']} with a parameter)")
    status(f"Not blended: {len(all_findings)}")
    out_path = Path(out)
    out_path.mkdir(parents=True, exist_ok=True)

    # Calibration-only mode: print metrics and exit
    if calibrate:
        edges = link(all_findings, path, supplied_sboms=supplied_sboms)
        (out_path / "graph.json").write_text(json.dumps(edges, indent=2) + "\n")
        status(f"Dependency graph: {len(edges)} edges")
        metrics = run_calibrate(path)
        if json_out:
            click.echo(json.dumps(metrics, indent=2))
        else:
            click.echo("Calibration metrics")
            click.echo(f"  Precision:       {metrics['precision']}")
            click.echo(f"  Recall:          {metrics['recall']}")
            click.echo(f"  True positives:  {metrics['true_positives']}")
            click.echo(f"  False positives: {metrics['false_positives']}")
            click.echo(f"  False negatives: {metrics['false_negatives']}")
            click.echo(f"  Expected:        {metrics['expected_positive']}")
            click.echo(f"  Total findings:  {metrics['total_findings']}")
        return

    all_findings = enrich_findings(all_findings)

    if reproducible:
        all_findings.sort(key=lambda f: (f.evidence_path, f.evidence_line or 0, f.family))
        for i, f in enumerate(all_findings, 1):
            f.id = f"QCI-{i:04d}"

    # Ignore
    ignored = []
    if ignore:
        all_findings, ignored = apply_ignore(all_findings, load_ignore(ignore))
        status(f"Ignored: {len(ignored)} findings")

    # Baseline diff
    baseline_diff = None
    if baseline:
        baseline_diff = diff_baseline(all_findings, load_baseline(baseline))
        status(f"Baseline diff: +{len(baseline_diff['new'])} new, -{len(baseline_diff['resolved'])} resolved")

    if save_baseline:
        write_baseline(all_findings, save_baseline)
        status(f"Baseline saved to {save_baseline}")

    edges = link(all_findings, path, supplied_sboms=supplied_sboms)
    if ownership is not None:
        assign_ownership(all_findings, edges, ownership)

    inv = Inventory(
        project=path.name,
        scanners_used=scanners_used,
        findings=all_findings,
    )
    inv.reproducible = reproducible
    inv.coverage = score_scanner(all_findings)
    inv.readiness_score, inv.priority_findings, inv.readiness_breakdown = compute_readiness(all_findings)
    inv.scan_coverage = coverage_summary()
    inv.scan_coverage["supplied_sboms"] = [
        {"app_path": scope, "file": source.name} for scope, source in sorted(sbom_inputs)
    ]
    # Calibration (only meaningful when scanning the test corpus; harmless otherwise)
    try:
        inv.calibration = run_calibrate(path)
    except Exception:
        inv.calibration = {}

    # Policy evaluation (before reports so HTML can show it)
    if policy or accepted_risks:
        if policy and not Path(policy).exists():
            click.echo(f"Policy file not found: {policy}", err=True)
            sys.exit(1)
        pol = load_policy(policy)
        acc = load_accepted_risks(accepted_risks)
        inv.policy_result = evaluate_policy(all_findings, pol, acc)

    write_reports(inv, out_path, edges=edges)
    status(f"Dependency graph: {len(inv.findings)} edges")

    # Extra compliance artifacts
    findings_export = [
        {
            "id": f.id, "family": f.family, "status": f.quantum_status.value,
            "path": f.evidence_path, "line": f.evidence_line,
            "app_path": edge["app_path"],
            **finding_remediation(f),
            **({"tls_policy": asdict(f.tls_policy)} if f.tls_policy is not None else {}),
            "priority": getattr(f, "priority_score", 0),
            "recommendation": getattr(f, "recommendation", ""),
            "timeline": getattr(f, "timeline_flags", []),
        }
        for f, edge in zip(all_findings, edges, strict=True)
    ]
    (out_path / "findings.json").write_text(json.dumps(findings_export, indent=2))

    summary = {
        "project": inv.project,
        "findings": len(all_findings),
        "readiness_score": inv.readiness_score,
        "scanners": scanners_used,
        "ruleset_hash": __import__("qci_pqc.compliance", fromlist=["ruleset_hash"]).ruleset_hash(),
        "reproducible": reproducible,
    }
    revision = ""
    try:
        import subprocess
        revision = subprocess.check_output(["git", "-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null", "rev-parse", "HEAD"], cwd=path, text=True, stderr=subprocess.DEVNULL, env={"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "PATH": "/usr/bin:/bin"}).strip()
    except Exception:
        revision = ""
    ticket_summary = None
    if tickets:
        ticket_path = out_path / "tickets.json"
        exported = export_tickets(all_findings, ticket_path)
        pending = sum(row["ticket_status"] == "pending" for row in findings_export)
        ticket_summary = {"exported": exported, "pending": pending}
        status(f"Exported {exported} ready tickets to {ticket_path}")
        if pending:
            status(f"{pending} findings are pending ownership metadata. See {out_path / 'findings.json'}.")

    supplier_reconciliation = None
    if supplier_cbom:
        supplier_reconciliation = reconcile(all_findings, supplier_cbom)
        reconciliation_path = out_path / "supplier-reconciliation.json"
        reconciliation_path.write_text(json.dumps(supplier_reconciliation, indent=2) + "\n")

    summary = {
        "project": inv.project,
        "findings": len(all_findings),
        "readiness_score": inv.readiness_score,
        "breakdown": inv.readiness_breakdown,
        "scanners": scanners_used,
        "ignored": len(ignored),
        "baseline_diff": baseline_diff,
        "outputs": {
            "report": str(out_path / "report.html"),
            "cbom": str(out_path / "cbom.json"),
            "sarif": str(out_path / "results.sarif"),
            "scan_coverage": str(out_path / "scan-coverage.json"),
        },
    }
    if ticket_summary is not None:
        summary["tickets"] = ticket_summary
        summary["outputs"]["tickets"] = str(ticket_path)
    if supplier_reconciliation is not None:
        summary["outputs"]["supplier_reconciliation"] = str(reconciliation_path)

    if json_out:
        click.echo(json.dumps(summary, indent=2))
    else:
        click.echo(f"Findings: {len(all_findings)}")
        click.echo("Readiness score: not scored" if inv.readiness_score is None else f"Readiness score: {inv.readiness_score}/100")
        if verbose and inv.readiness_breakdown:
            b = inv.readiness_breakdown
            click.echo(f"  Vulnerable: {b.get('vulnerable_count', 0)}  Weak: {b.get('weak_count', 0)}  PQC: {b.get('pqc_count', 0)}")
            click.echo(f"  Formula: {b.get('formula', '')}")
        q = inv.coverage.get("quantum")
        if q:
            click.echo(f"Quantum form recognition: {q.recognised}/{q.total}")
        click.echo(f"Reports written to {out_path}/")
        click.echo(f"  - {out_path}/report.html")
        click.echo(f"  - {out_path}/cbom.json")
        click.echo(f"  - {out_path}/results.sarif")
        click.echo(f"  - {out_path}/findings.json")
        click.echo(f"  - {out_path}/evidence-manifest.json")
        if supplier_reconciliation is not None:
            click.echo(f"  - {reconciliation_path}")

    # Policy artifacts, then the manifest, then the gate
    waived_keys = set()
    written = ["report.html", "cbom.json", "results.sarif", "findings.json", "scan-coverage.json"]
    if inv.policy_result:
        (out_path / "policy-result.json").write_text(json.dumps(inv.policy_result, indent=2))
        written.append("policy-result.json")
    else:
        stale = out_path / "policy-result.json"
        if stale.exists():
            stale.unlink()
    if tickets:
        written.append("tickets.json")
    else:
        old = out_path / "tickets.json"
        if old.exists():
            old.unlink()
    if supplier_cbom:
        written.append("supplier-reconciliation.json")
    else:
        old = out_path / "supplier-reconciliation.json"
        if old.exists():
            old.unlink()
    graph = out_path / "graph.json"
    if graph.exists():
        written.append("graph.json")
    evidence_manifest(out_path, summary, reproducible=reproducible, policy=inv.policy_result, revision=revision, written=written)
    if inv.policy_result:
        n_viol = len(inv.policy_result.get("violations", []))
        n_waived = len(inv.policy_result.get("waived", []))
        waived_keys = {w.get("key") for w in inv.policy_result.get("waived", [])}
        status(f"Policy: {n_viol} violations, {n_waived} waived")
        if not inv.policy_result.get("passed", True):
            click.echo(f"Policy violations: {n_viol}", err=True)
            sys.exit(1)

    if inv.scan_coverage.get("partial"):
        click.echo(f"Incomplete scan: {len(inv.scan_coverage.get('skipped', []))} skipped", err=True)
        sys.exit(1)

    from .policy import finding_key
    open_findings = [f for f in all_findings if finding_key(f) not in waived_keys]
    if fail_on == "vulnerable" and any(f.quantum_status.value == "vulnerable" for f in open_findings):
        click.echo("Failing due to Shor-vulnerable findings.", err=True)
        sys.exit(1)
    if fail_on == "weak" and any(f.classical_weak or f.quantum_status.value == "weak" for f in open_findings):
        click.echo("Failing due to weak findings.", err=True)
        sys.exit(1)


if __name__ == "__main__":
    cli()
