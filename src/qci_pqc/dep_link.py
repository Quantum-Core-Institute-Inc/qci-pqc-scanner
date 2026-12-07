"""Link a finding to the dependency that provides it."""
from pathlib import Path


def link_finding(finding_path: str, manifests: dict[str, list[str]]) -> str:
    """Return the dependency whose manifest is nearest the finding."""
    finding = Path(finding_path)
    best, best_len = "", -1
    for manifest, deps in manifests.items():
        parent = Path(manifest).parent
        try:
            finding.relative_to(parent)
        except ValueError:
            continue
        if len(parent.parts) > best_len and deps:
            best, best_len = deps[0], len(parent.parts)
    return best
