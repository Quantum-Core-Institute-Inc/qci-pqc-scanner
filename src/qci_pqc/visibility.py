"""Describe the evidence available to this scan and the limits of its inspection."""

from __future__ import annotations

from .models import Finding

_STATIC = {
    "source_config": "Source and configuration files",
    "certificates_keys": "Certificate and key files",
    "dependencies": "Dependency manifests",
    "infrastructure": "Checked-in infrastructure",
    "artifacts": "Binaries and archives",
    "supplied_sboms": "Supplied dependency SBOMs",
    "external_adapters": "External scanner adapters",
    "scan_inputs": "General scan inputs",
}
_RUNTIME = {
    "deployed_configuration": "Deployed infrastructure configuration",
    "network": "Live endpoints and negotiated TLS",
    "kms_hsm": "Live KMS and HSM state",
    "identity": "Live identity and access policy",
}


def build(coverage: dict, findings: list[Finding]) -> dict:
    counts = coverage.get("inspected_inputs", {})
    exclusions = coverage.get("exclusions", [])
    infrastructure = []
    layers_with_gaps = {entry["layer"] for entry in exclusions}
    for finding in findings:
        policy = finding.tls_policy
        if policy is None:
            continue
        unresolved = (
            policy.resolution == "unknown" or policy.reference_resolution == "unknown"
            or (finding.source_scanner == "qci-terraform-tls" and not policy.minimum_tls_version)
        )
        if unresolved:
            layers_with_gaps.add("infrastructure")
        infrastructure.append({
            "finding_id": finding.id, "path": finding.evidence_path, "line": finding.evidence_line,
            "resource": policy.resource, "field": policy.field,
            "resolution": policy.resolution, "reference_resolution": policy.reference_resolution,
            "reference": policy.reference, "policy": policy.policy,
            "value_path": policy.value_path, "value_line": policy.value_line,
            "minimum_tls_version": policy.minimum_tls_version,
            "unresolved": unresolved, "reason": policy.reason,
        })

    layers = []
    for layer, label in _STATIC.items():
        count = counts.get(layer, 0)
        has_gaps = layer in layers_with_gaps
        if count:
            status = "partially_inspected" if has_gaps else "inspected"
        elif has_gaps or layer in {"external_adapters", "scan_inputs"}:
            status = "skipped"
        else:
            status = "unavailable"
        if layer == "scan_inputs" and not has_gaps:
            continue
        layers.append({"id": layer, "label": label, "status": status, "inputs_inspected": count})

    layers.extend(
        {"id": layer, "label": label, "status": "unavailable", "inputs_inspected": 0,
         "reason": "This file scan has no collector or input for this evidence."}
        for layer, label in _RUNTIME.items()
    )
    return {
        "schema_version": 1,
        "layers": layers,
        "supplied_sboms": coverage.get("supplied_sboms", []),
        "exclusions": exclusions,
        "infrastructure_settings": infrastructure,
    }
