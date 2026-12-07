"""Compare what the scanner found with what an imported CBOM declares."""

import json
from pathlib import Path


def _names(cbom: dict) -> set[str]:
    out = set()
    for c in cbom.get("components", []):
        name = (c.get("name") or "").strip()
        if name:
            out.add(name.upper())
        crypto = c.get("cryptoProperties") or {}
        alg = (crypto.get("algorithmProperties") or {}).get("primitive") or ""
        if alg:
            out.add(str(alg).upper())
        for prop in c.get("properties") or []:
            if prop.get("name") in {"qci:signatureFamily", "qci:issuerKeyFamily"} and prop.get("value"):
                out.add(str(prop["value"]).upper())
    return out


def reconcile(scanned, imported) -> dict:
    """Compare sets of names or scan findings against a supplier CBOM."""
    if isinstance(imported, Path):
        theirs = _names(json.loads(imported.read_text()))
        ours = {f.family.upper() for f in scanned if f.family}
        return {
            "supplier": imported.name,
            "in_both": sorted(ours & theirs),
            "only_in_supplier": sorted(theirs - ours),
            "only_in_scan": sorted(ours - theirs),
        }
    return {
        "both": sorted(scanned & imported),
        "scan_only": sorted(scanned - imported),
        "import_only": sorted(imported - scanned),
    }
