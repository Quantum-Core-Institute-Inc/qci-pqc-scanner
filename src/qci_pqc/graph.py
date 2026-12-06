"""Link findings to their application boundary and known library."""

from __future__ import annotations

from dataclasses import asdict
from functools import cache
from pathlib import Path
import tokenize

from .image_dpkg import DPKG_STATUS
from .models import Finding
from .python_links import dependencies, python_calls
from .supplied_sbom import combine

# Lockfiles can be shared across a workspace. A package or build manifest
# identifies a boundary even when its dependencies are resolved elsewhere.
APP_MANIFESTS = (
    "package.json", "pyproject.toml", "setup.cfg", "setup.py", "go.mod",
    "pom.xml", "build.gradle.kts", "build.gradle", "settings.gradle.kts",
    "settings.gradle", "Cargo.toml", "Gemfile", "composer.json", "requirements.txt",
)


def link(findings: list[Finding], root: Path, *, discover_boundaries: bool = True,
         supplied_sboms: dict[Path, dict] | None = None) -> list[dict]:
    supplied_sboms = supplied_sboms or {}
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
            marker = manifest(ancestor)
            if marker is not None or ancestor in supplied_sboms:
                return ancestor, marker
        return Path("."), None

    @cache
    def calls(evidence: Path) -> dict[tuple[int, str], tuple[str, str, int]]:
        source = base / evidence
        try:
            if not source.resolve().is_relative_to(base):
                return {}
            with tokenize.open(source) as stream:
                return python_calls(stream.read())
        except (OSError, RuntimeError, SyntaxError, UnicodeError):
            return {}

    @cache
    def app_dependencies(directory: Path) -> dict[str, dict]:
        return dependencies(base, directory, include_constraints=directory in supplied_sboms)

    @cache
    def local_module(evidence_dir: Path, directory: Path, package: str) -> bool:
        # A source-local module with the same import name makes the installed
        # distribution ambiguous without the application's runtime import path.
        for location in {evidence_dir, directory, directory / "src", Path(".")}:
            if (base / location / f"{package}.py").is_file() or (base / location / package).is_dir():
                return True
        return False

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
        image = f.image_library
        if image is not None:
            app_path, marker = Path(image.archive), None
        attribution = None
        wrapper = f.python_wrapper
        if (
            base is not None and ".." not in evidence.parts and (marker is not None or app_path in supplied_sboms)
            and evidence.suffix == ".py"
        ):
            use = None
            if wrapper is not None:
                use = (wrapper.package, wrapper.api, wrapper.provider_import_line)
            elif "qci-pattern" in f.source_scanner.split("+"):
                family = "AES-GCM" if f.family == "AES" and f.parameter_set == "GCM" else f.family
                use = calls(evidence).get((f.evidence_line, family))
            if use:
                package, api, import_line = use
                record = app_dependencies(app_path).get(package)
                supplied = supplied_sboms.get(app_path, {}).get(package)
                if supplied is not None:
                    record = combine(record, supplied)
                if record is not None and not local_module(evidence.parent, app_path, package):
                    attribution = {
                        "package": package, "api": api, "import_line": import_line,
                        "call_line": f.evidence_line,
                        **{key: value for key, value in record.items() if not key.startswith("_")},
                    }
        edges.append({
            "finding": f.family,
            "path": f.evidence_path,
            "app": app if app_path == Path(".") else app_path.as_posix(),
            "app_path": app_path.as_posix(),
            "app_manifest": marker.as_posix() if marker is not None else None,
            **({
                "app_kind": "container",
                "image_library_evidence": {
                    **asdict(image),
                    "version_status": "observed" if image.version else "unknown",
                    "version_source": DPKG_STATUS.as_posix() if image.version else None,
                },
            } if image is not None else {}),
            "library": attribution["package"] if attribution else f.family if image or f.source_scanner == "qci-deps" else "",
            **({"library_attribution": attribution} if attribution is not None else {}),
            **({"python_wrapper": asdict(wrapper)} if wrapper is not None else {}),
            "implemented_by": f.parameter_set or "",
        })
    return edges
