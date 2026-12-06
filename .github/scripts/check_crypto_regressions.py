"""Compare the PR base and merge result with the same scanner build."""

import argparse
from pathlib import Path

from qci_pqc.coverage import summary
from qci_pqc.models import QuantumStatus
from qci_pqc.policy import finding_key
from qci_pqc.scanner import scan_path


def vulnerable_findings(root: Path) -> set[str]:
    findings = {
        finding_key(finding)
        for finding in scan_path(root)
        if finding.quantum_status == QuantumStatus.VULNERABLE
    }
    coverage = summary()
    if coverage["partial"]:
        skipped = "\n".join(coverage["skipped"])
        raise SystemExit(f"Incomplete scan of {root.name}:\n{skipped}")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("merged", type=Path)
    args = parser.parse_args()

    for root in (args.base, args.merged):
        if not root.is_dir():
            parser.error(f"Scan directory does not exist: {root}")

    base = vulnerable_findings(args.base)
    merged = vulnerable_findings(args.merged)
    new = sorted(merged - base)
    print(f"New vulnerable findings: {len(new)}")
    for key in new:
        print(f"  {key}")
    return int(bool(new))


if __name__ == "__main__":
    raise SystemExit(main())
