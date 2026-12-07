"""Read a CycloneDX CBOM produced by another tool."""
import json
from pathlib import Path


def import_cbom(path: Path) -> list[dict]:
    """Return the cryptographic components from a CBOM file."""
    data = json.loads(path.read_text())
    out = []
    for comp in data.get("components", []):
        crypto = comp.get("cryptoProperties") or {}
        if not crypto and comp.get("type") != "cryptographic-asset":
            continue
        algo = (crypto.get("algorithmProperties") or {}).get("name") or comp.get("name")
        out.append({
            "name": algo,
            "bom_ref": comp.get("bom-ref", ""),
            "asset_type": crypto.get("assetType", ""),
        })
    return out
