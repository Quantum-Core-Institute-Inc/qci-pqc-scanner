"""Link findings to their application boundary and known library."""

from __future__ import annotations

from functools import cache
from pathlib import Path

from .models import Finding

# Lockfiles can be shared across a workspace. A package or build manifest
# identifies a boundary even when its dependencies are resolved elsewhere.
APP_MANIFESTS = (
    "package.json", "pyproject.toml", "setup.cfg", "setup.py", "go.mod",
    "pom.xml", "build.gradle.kts", "build.gradle", "settings.gradle.kts",
    "settings.gradle", "Cargo.toml", "Gemfile", "composer.json", "requirements.txt",
)


def link(findings: list[Finding], root: Path, *, discover_boundaries: bool = True) -> list[dict]:
    app = root.name
    base = root.resolve() if discover_boundaries else None

    @cache
    def manifest(directory: Path) -> Path | None:
        for name in APP_MANIFESTS:
            candidate = directory / name
            if (base / candidate).is_file() and not (base / candidate).is_symlink():
                return candidate
        return None

    @cache
    def boundary(directory: Path) -> tuple[Path, Path | None]:
        for ancestor in (directory, *directory.parents):
            if (marker := manifest(ancestor)) is not None:
                return ancestor, marker
        return Path("."), None

    edges = []
    for f in findings:
        evidence = Path(f.evidence_path)
        if base is not None and evidence.is_absolute():
            # Some adapters emit absolute locations. Keep paths outside the scan
            # root on the fallback label and never probe their directories.
            try:
                evidence = evidence.relative_to(base)
            except ValueError:
                evidence = Path("..")
        app_path, marker = (Path("."), None) if base is None or ".." in evidence.parts else boundary(evidence.parent)
        edges.append({
            "finding": f.family,
            "path": f.evidence_path,
            "app": app if app_path == Path(".") else app_path.as_posix(),
            "app_path": app_path.as_posix(),
            "app_manifest": marker.as_posix() if marker is not None else None,
            "library": f.family if f.source_scanner == "qci-deps" else "",
            "implemented_by": f.parameter_set or "",
        })
    return edges
