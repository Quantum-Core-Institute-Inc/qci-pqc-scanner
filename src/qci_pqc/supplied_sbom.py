"""Read explicitly scoped CycloneDX dependency evidence for Python attribution."""

from __future__ import annotations

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import unquote

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .python_links import PACKAGE


def _objects(value: object) -> list[dict]:
    return [entry for entry in value if isinstance(entry, dict)] if isinstance(value, list) else []


def _ref(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def load(inputs: tuple[tuple[str, Path], ...], root: Path) -> dict[Path, dict]:
    records = {}
    base = root.resolve()
    for scope, path in inputs:
        app = Path(scope)
        if scope != app.as_posix() or app.is_absolute() or ".." in app.parts:
            raise ValueError(f"Expected a normalized scan-relative application directory, got {scope!r}")
        folder = (base / app).resolve()
        if not folder.is_relative_to(base) or not folder.is_dir():
            raise ValueError(f"Application directory is outside the scan or does not exist: {scope!r}")
        if app in records:
            raise ValueError(f"Supply only one SBOM per application directory: {scope!r}")

        raw = path.read_bytes()
        bom = json.loads(raw)
        if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
            raise ValueError(f"{path.name}: expected a CycloneDX JSON document")
        metadata = bom.get("metadata")
        owner = metadata.get("component") if isinstance(metadata, dict) else None
        if not isinstance(owner, dict) or not _ref(app_ref := owner.get("bom-ref")):
            raise ValueError(f"{path.name}: the root metadata component needs a bom-ref")

        entries = _objects(bom.get("dependencies"))
        roots = [entry for entry in entries if entry.get("ref") == app_ref]
        if len(roots) != 1 or not isinstance(refs := roots[0].get("dependsOn"), list):
            raise ValueError(f"{path.name}: expected one dependsOn list for the root component")
        components = _objects(bom.get("components"))
        counts = Counter(c["bom-ref"] for c in components if _ref(c.get("bom-ref")))
        if app_ref in counts or any(not _ref(ref) or counts[ref] != 1 for ref in refs):
            raise ValueError(f"{path.name}: a root dependency reference is missing or ambiguous")

        direct_refs = set(refs)
        records[app] = {}
        matching = [
            c for c in components
            if _ref(c.get("bom-ref")) and c["bom-ref"] in direct_refs
            and c.get("type") == "library" and isinstance(c.get("purl"), str)
            and re.match(rf"^pkg:pypi/{PACKAGE}(?:[@?#]|$)", c["purl"], re.IGNORECASE)
        ]
        if matching:
            versions = set()
            for component in matching:
                match = re.fullmatch(rf"pkg:pypi/{PACKAGE}(?:@([^?#]+))?", component["purl"], re.IGNORECASE)
                purl_version = unquote(match[1]) if match and match[1] else None
                version = component.get("version", purl_version)
                try:
                    parsed = Version(version) if isinstance(version, str) else None
                    if match is None or (purl_version and parsed != Version(purl_version)):
                        parsed = None
                except InvalidVersion:
                    parsed = None
                versions.add(parsed)
            resolved = path.resolve()
            label = resolved.relative_to(base).as_posix() if resolved.is_relative_to(base) else path.name
            records[app][PACKAGE] = {
                "source": label, "sha256": sha256(raw).hexdigest(), "root_ref": app_ref,
                "component_refs": sorted({c["bom-ref"] for c in matching}),
                "version": str(next(iter(versions))) if len(versions) == 1 and None not in versions else None,
            }
    return records


def combine(local: dict | None, evidence: dict) -> dict:
    """Use the input's exact version only when local dependency evidence agrees."""
    local = local or {}
    version = evidence["version"]
    if version is not None:
        try:
            parsed = Version(version)
            compatible = all(parsed in SpecifierSet(spec) for spec in local.get("_constraints", []))
            locked = local.get("_locked", [])
            compatible &= not locked or {parsed} == {Version(value) for value in locked}
        except (InvalidSpecifier, InvalidVersion):
            compatible = False
    else:
        compatible = False
    return {
        "dependency_manifest": local.get("dependency_manifest"),
        "version": version if compatible else None,
        "version_status": "supplied" if compatible else "conflicting" if version is not None else "unknown",
        "version_source": evidence["source"] if compatible else None,
        "supplied_sbom": evidence,
    }
