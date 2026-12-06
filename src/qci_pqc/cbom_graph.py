"""Project the application attribution graph into a CycloneDX 1.6 CBOM."""

from collections.abc import Callable
import json
from urllib.parse import quote
from uuid import NAMESPACE_URL, uuid5


def stable_ref(kind: str, *identity: object) -> str:
    key = json.dumps((kind, *identity), separators=(",", ":"))
    return f"qci:{kind}:{uuid5(NAMESPACE_URL, key)}"


def add_components_and_links(
    project: str,
    components: list[dict],
    rows_by_ref: dict[str, dict],
    reserve: Callable[[str], str],
) -> list[dict]:
    """Add application ownership and evidence-backed library implementation links."""
    applications = {".": project}
    depends_on: dict[str, list[str]] = {project: []}
    provides: dict[str, list[str]] = {}
    libraries: dict[tuple, str] = {}

    for component in list(components):
        finding_ref = component["bom-ref"]
        row = rows_by_ref.get(finding_ref)
        app_path = row["app_path"] if row else "."
        if app_path not in applications:
            kind = row.get("app_kind", "application")
            app_ref = reserve(stable_ref(kind, project, app_path))
            applications[app_path] = app_ref
            components.append({
                "type": kind,
                "bom-ref": app_ref,
                "name": row["app"],
                "properties": [
                    {"name": "qci:applicationPath", "value": app_path},
                    *([{"name": "qci:applicationManifest", "value": row["app_manifest"]}]
                      if row["app_manifest"] else []),
                ],
            })
            depends_on[project].append(app_ref)
            depends_on[app_ref] = []
        app_ref = applications[app_path]
        depends_on[app_ref].append(finding_ref)

        attribution = row.get("library_attribution") if row else None
        wrapper = row.get("python_wrapper") if row else None
        if wrapper:
            component.setdefault("properties", []).extend([
                {"name": "qci:implementationPath", "value": wrapper["implementation_path"]},
                {"name": "qci:implementationLine", "value": str(wrapper["implementation_line"])},
                {"name": "qci:wrapperFunction", "value": wrapper["function"]},
                {"name": "qci:wrapperImportLine", "value": str(wrapper["wrapper_import_line"])},
            ])
        if app_path != "." or attribution:
            component.setdefault("properties", []).append({"name": "qci:applicationRef", "value": app_ref})
        if not attribution:
            continue

        package = attribution["package"]
        version = attribution["version"]
        status = attribution["version_status"]
        manifest = attribution["dependency_manifest"]
        version_source = attribution["version_source"]
        key = (app_path, package, version, status, manifest, version_source)
        if key not in libraries:
            library_ref = reserve(stable_ref("library", project, *key))
            libraries[key] = library_ref
            properties = [
                {"name": "qci:applicationRef", "value": app_ref},
                {"name": "qci:versionStatus", "value": status},
            ]
            if manifest:
                properties.insert(1, {"name": "qci:dependencyManifest", "value": manifest})
            if supplied := attribution.get("supplied_sbom"):
                properties.extend([
                    {"name": "qci:sbomSource", "value": supplied["source"]},
                    {"name": "qci:sbomSha256", "value": supplied["sha256"]},
                    {"name": "qci:sbomRootRef", "value": supplied["root_ref"]},
                    *({"name": "qci:sbomComponentRef", "value": ref} for ref in supplied["component_refs"]),
                ])
            if version_source:
                properties.append({"name": "qci:versionSource", "value": version_source})
            purl = f"pkg:pypi/{package}"
            if version:
                purl += f"@{quote(version, safe='')}"
            components.append({
                "type": "library",
                "bom-ref": library_ref,
                "name": package,
                "purl": purl,
                **({"version": version} if version else {}),
                "properties": properties,
            })
            depends_on[app_ref].append(library_ref)
            provides[library_ref] = []

        library_ref = libraries[key]
        provides[library_ref].append(finding_ref)
        component["properties"].extend([
            {"name": "qci:libraryRef", "value": library_ref},
            {"name": "qci:libraryApi", "value": attribution["api"]},
            {"name": "qci:libraryImportLine", "value": str(attribution["import_line"])},
        ])

    return [
        *({"ref": ref, "dependsOn": targets} for ref, targets in depends_on.items()),
        *({"ref": ref, "provides": targets} for ref, targets in provides.items()),
    ]
