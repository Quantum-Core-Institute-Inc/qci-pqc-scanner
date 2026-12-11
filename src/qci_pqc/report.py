"""Report generation: CycloneDX CBOM, SARIF, and self-contained HTML."""

import html
import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
import re
from .cbom_graph import add_components_and_links, stable_ref
from .compliance import finding_remediation
from .graph import link
from .image_dpkg import DPKG_STATUS
from .infrastructure_evidence import tls_policy_details
from .models import Finding, Inventory, QuantumStatus
from .ownership import OWNERSHIP_FIELDS
from .visibility import build as build_visibility


def _link_certificates(components: list[dict], findings, reserve) -> list[dict]:
    """Attach a parsed certificate's public key and signature as referenced components."""
    groups = {}
    for finding in findings:
        if finding.certificate is not None:
            key = (finding.evidence_path, finding.certificate.fingerprint)
            groups.setdefault(key, {})[finding.certificate_role] = finding
    by_ref = {component["bom-ref"]: component for component in components}
    nested_refs = set()
    for group in groups.values():
        subject = group.get("subject-key")
        if subject is None:
            continue
        evidence = subject.certificate
        cert = by_ref[subject.id]
        crypto = cert["cryptoProperties"]
        algorithm = crypto.pop("algorithmProperties")
        algorithm.pop("executionEnvironment", None)
        algorithm["primitive"] = evidence.key_primitive
        algorithm["cryptoFunctions"] = list(evidence.key_functions)
        fallback_oid = crypto.pop("oid", "")
        key_oid = evidence.public_key_oid or fallback_oid
        key_ref = reserve(f"{subject.id}:public-key")
        key_alg_ref = reserve(f"{key_ref}:algorithm")
        key_properties = {"type": "public-key", "algorithmRef": key_alg_ref}
        if subject.family == "RSA" and algorithm["parameterSetIdentifier"].isdigit():
            key_properties["size"] = int(algorithm["parameterSetIdentifier"])
        children = [
            {
                "type": "cryptographic-asset",
                "bom-ref": key_ref,
                "name": f"{subject.family} subject public key",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": key_properties,
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": key_alg_ref,
                "name": subject.family,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": algorithm,
                    **({"oid": key_oid} if key_oid else {}),
                },
            },
        ]
        props = crypto.setdefault("certificateProperties", {})
        props.update({
            "certificateFormat": "X.509",
            "notValidBefore": evidence.not_before,
            "notValidAfter": evidence.not_after,
            "subjectPublicKeyRef": key_ref,
        })
        signature = group.get("signature")
        if signature:
            component = by_ref[signature.id]
            component["name"] = evidence.signature_name
            sig_crypto = component["cryptoProperties"]
            sig_crypto["oid"] = evidence.signature_oid
            sig_algo = sig_crypto["algorithmProperties"]
            sig_algo.pop("executionEnvironment", None)
            if signature.family != evidence.signature_name:
                sig_algo.pop("parameterSetIdentifier", None)
                component["description"] = f"Certificate signature algorithm {evidence.signature_name}"
            sig_algo["primitive"] = "signature"
            sig_algo["cryptoFunctions"] = ["sign", "verify"]
            component.pop("evidence", None)
            children.append(component)
            nested_refs.add(signature.id)
            props["signatureAlgorithmRef"] = signature.id
            cert["properties"].append({"name": "qci:signatureFamily", "value": signature.family})
            if issuer_key := group.get("issuer-key"):
                # The linked signature already identifies the issuing algorithm and its digest.
                nested_refs.add(issuer_key.id)
                cert["properties"].append({"name": "qci:issuerKeyFamily", "value": issuer_key.family})
        cert["components"] = children
    return [component for component in components if component["bom-ref"] not in nested_refs]


_OWNERSHIP_PROPERTIES = {"owner": "owner", "system": "system", "data_lifetime": "dataLifetime"}


def _remediation_properties(finding: Finding) -> list[dict]:
    remediation = finding_remediation(finding)
    properties = [
        {"name": "qci:findingId", "value": finding.id},
        {"name": "qci:ticketStatus", "value": remediation["ticket_status"]},
        {"name": "qci:missingTicketFields", "value": ",".join(remediation["missing_ticket_fields"])},
    ]
    for field, name in _OWNERSHIP_PROPERTIES.items():
        properties.append({"name": f"qci:{name}", "value": remediation[field] or ""})
        if source := remediation["ownership_sources"][field]:
            properties.append({"name": f"qci:{name}Source", "value": source})
    return properties


_TLS_POLICY_PROPERTIES = {
    "resource": "infrastructureResource",
    "field": "infrastructureField",
    "listener_protocol": "listenerProtocol",
    "resolution": "policyResolution",
    "policy": "tlsPolicy",
    "reference": "policyReference",
    "value_path": "policyValuePath",
    "value_line": "policyValueLine",
    "minimum_tls_version": "tlsMinimumVersion",
    "maximum_tls_version": "tlsMaximumVersion",
    "cipher_suite": "tlsCipherSuite",
    "mode": "tlsMode",
    "reference_resolution": "policyReferenceResolution",
    "validation_hostname": "tlsValidationHostname",
    "trust": "tlsTrust",
    "targets": "infrastructureTargets",
    "protocol_source": "tlsProtocolSource",
    "reason": "policyResolutionNote",
}


def _tls_policy_properties(finding: Finding) -> list[dict]:
    policy = finding.tls_policy
    if policy is None:
        return []
    return [
        {"name": f"qci:{name}", "value": ", ".join(value) if isinstance(value, tuple) else str(value)}
        for field, name in _TLS_POLICY_PROPERTIES.items()
        if (value := getattr(policy, field)) is not None and value != ()
    ]


def to_cyclonedx(inv: Inventory, *, edges: list[dict] | None = None) -> dict:
    """CycloneDX 1.6 CBOM with cryptographic component properties."""
    import uuid
    project_ref = inv.project or "qci:project"
    components = []
    export_findings = []
    rows_by_ref = {}
    refs = {project_ref}

    def reserve(preferred: str) -> str:
        ref = preferred
        suffix = 2
        while ref in refs:
            ref = f"{preferred}:{suffix}"
            suffix += 1
        refs.add(ref)
        return ref

    for index, finding in enumerate(inv.findings):
        row = edges[index] if edges is not None else None
        preferred = finding.id
        if row is not None or not preferred:
            preferred = stable_ref(
                "finding", inv.project, finding.evidence_path, finding.evidence_line,
                finding.family, finding.role, finding.parameter_set, finding.source_scanner,
                finding.certificate.fingerprint if finding.certificate else None,
                finding.certificate_role,
                *([finding.image_library.abi] if finding.image_library else []),
                *([finding.tls_policy.resource, finding.tls_policy.field] if finding.tls_policy else []),
            )
        ref = reserve(preferred)
        f = replace(finding, id=ref) if ref != finding.id else finding
        export_findings.append(f)
        if row is not None:
            rows_by_ref[ref] = row
        # Map role to CycloneDX primitive where possible
        fam_l = f.family.lower()
        role = (f.role or "").lower()
        if role in ("sign", "signature") or "withrsa" in fam_l or "withecdsa" in fam_l or fam_l in {"ecdsa", "ec"}:
            primitive = "signature"
        elif role == "encrypt" and "rsa" in fam_l:
            primitive = "pke"
        elif role == "keygen" and "rsa" in fam_l:
            primitive = "pke"
        elif role == "keygen" and fam_l in {"ecdsa", "ec", "ed25519"}:
            primitive = "signature"
        elif role in ("kem",):
            primitive = "kem"
        elif role in ("kex",):
            primitive = "key-agree"
        elif role == "hash":
            primitive = "hash"
        elif role == "mac":
            primitive = "mac"
        elif role in {"encrypt", "decrypt"}:
            primitive = "ae"
        else:
            primitive = "other"

        # Map role to allowed cryptoFunctions enum
        func_map = {
            "kem": "encapsulate",
            "kex": "keyderive",
            "sign": "sign",
            "signature": "sign",
            "hash": "digest",
            "encrypt": "encrypt",
            "decrypt": "decrypt",
            "keygen": "keygen",
            "key": "other",
            "mac": "tag",
            "cipher": "encrypt",
        }
        crypto_func = func_map.get((f.role or "").lower(), "other")

        asset_type = "algorithm"
        if f.role in ("cert",) or "cert" in f.family.lower():
            asset_type = "certificate"
        elif f.role in ("key", "keygen"):
            asset_type = "related-crypto-material"

        param = f.parameter_set or ""
        curve = getattr(f, "curve", "") or ""
        # Scorer wants a numeric key size and a separate curve/mode, not "RSA-2048".
        key_size = ""
        mode = ""
        if param.upper().startswith("P-") or param.lower().startswith("secp"):
            curve = param if param.upper().startswith("P-") else param
        size_m = re.search(r"(\d{3,5})", param)
        if size_m and f.family in {"RSA", "DSA", "DH"} and not param.upper().startswith("SHA"):
            key_size = size_m.group(1)
        elif size_m and param[:1].isdigit() and f.family not in {"ECDSA", "ECDH", "ECC-P-256", "ECC-P-384"} and "ML" not in param.upper():
            key_size = size_m.group(1)
        elif "-" in param and param.split("-")[-1].isdigit() and not param.upper().startswith("P-") and not param.upper().startswith("SHA"):
            key_size = param.split("-")[-1]
        if param.upper().startswith("P-") or "SECP" in param.upper():
            key_size = ""
            curve = param if param.upper().startswith("P-") else param
        for known in ("ECB", "GCM", "CBC", "CTR", "CFB", "OFB", "CCM", "XTS"):
            if known in re.split(r"[-/_ ]", (param + "-" + f.family).upper()):
                mode = known.lower()
                break
        param_id = key_size or curve or (
            param if re.fullmatch(r"SHA-(?:1|224|256|384|512)|SHA3-(?:224|256|384|512)|MD5", param) else f.family
        )
        algo_props = {
            "primitive": primitive,
            "parameterSetIdentifier": param_id,
            "cryptoFunctions": [crypto_func],
            "executionEnvironment": "software-plain-ram",
        }
        if curve:
            algo_props["curve"] = curve
        if mode:
            algo_props["mode"] = mode
        # Quantum resistance hint
        fam = f.family.upper()
        pqc = any(n in fam for n in ("ML-KEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM", "FALCON"))
        if pqc and ("512" in fam or "44" in fam):
            algo_props["nistQuantumSecurityLevel"] = 1
        elif pqc and ("768" in fam or "65" in fam):
            algo_props["nistQuantumSecurityLevel"] = 3
        elif pqc and ("1024" in fam or "87" in fam):
            algo_props["nistQuantumSecurityLevel"] = 5
        elif f.quantum_status.value in ("vulnerable", "weak"):
            algo_props["nistQuantumSecurityLevel"] = 0

        name = f.family
        if "/" in name or name.endswith("-Cipher") or name.endswith("-Config"):
            risk_category = name
            name = f.parameter_set or "unspecified"
        else:
            risk_category = ""
        origin = {
            "qci-artifact": "artifact",
            "qci-deps": "dependency",
            "qci-crossmod": "source",
            "qci-ssh-config": "config",
            "qci-kms-config": "config",
            "qci-terraform-tls": "config",
            "qci-kubernetes-tls": "config",
            "qci-envoy-tls": "config",
        }.get(f.source_scanner, "config" if (f.evidence_path or "").endswith((".conf", ".cnf", ".yml", ".yaml", ".properties", ".json")) else "source")
        crypto = {
            "assetType": asset_type,
            "algorithmProperties": {k: v for k, v in algo_props.items() if v is not None},
        }
        if asset_type == "certificate" and (getattr(f, "subject", "") or getattr(f, "not_after", "")):
            crypto["certificateProperties"] = {
                "subjectName": getattr(f, "subject", "") or None,
                "issuerName": getattr(f, "issuer", "") or None,
                "notValidAfter": ((getattr(f, "not_after", "") or "") + ("T00:00:00Z" if getattr(f, "not_after", "") and "T" not in getattr(f, "not_after", "") else "")) or None,
            }
            crypto["certificateProperties"] = {k: v for k, v in crypto["certificateProperties"].items() if v}
        if asset_type == "related-crypto-material":
            crypto["relatedCryptoMaterialProperties"] = {"type": "private-key" if "PRIVATE" in (f.evidence_snippet or "") else "public-key"}
        if (f.role or "") == "protocol":
            crypto["protocolProperties"] = {"type": "tls", "version": f.parameter_set or f.family}
        version = re.fullmatch(r"(TLS|SSL)-(\d\.\d)", f.family or "")
        if version and (f.role or "") == "protocol":
            # A protocol version is a protocol asset with a version, not an algorithm.
            crypto = {"assetType": "protocol",
                      "protocolProperties": {"type": "tls" if version.group(1) == "TLS" else "ssl",
                                             "version": f"{version.group(1)}v{version.group(2)}"}}
        if (f.role or "") == "cipher-suite":
            # A cipher suite is a property of the protocol, not an algorithm of its own.
            crypto = {"assetType": "protocol",
                      "protocolProperties": {"type": "tls", "cipherSuites": [{"name": f.family}]}}
        if policy := f.tls_policy:
            crypto = {"assetType": "protocol", "protocolProperties": {"type": "tls"}}
            if policy.cipher_suite:
                crypto["protocolProperties"]["cipherSuites"] = [{"name": policy.cipher_suite}]
        # NIST OIDs where known
        oid_map = {
            "ML-KEM-512": "2.16.840.1.101.3.4.4.1",
            "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
            "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
            "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
            "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
            "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
                        "RSA": "1.2.840.113549.1.1.1",
            "ECDSA": "1.2.840.10045.2.1",
            "Ed25519": "1.3.101.112",
        }
        oid = None
        for k, v in oid_map.items():
            if k.lower() in f.family.lower():
                oid = v
                break
        if oid and (f.role or "") != "cipher-suite":   # a suite name contains "RSA"; it has no OID of its own
            crypto["oid"] = oid

        # Quantum resistance property
        qr = {
            "vulnerable": "vulnerable",
            "pqc": "resistant",
            "hybrid": "hybrid",
            "weak": "vulnerable",
            "safe_symmetric": "resistant",
        }.get(f.quantum_status.value, "unknown")

        if f.family in {"HMAC", "PBKDF2"} and re.fullmatch(r"SHA-(?:1|224|256|384|512)|SHA3-(?:224|256|384|512)|MD5", param):
            name = f"{f.family}-{param}"
        if f.source_scanner == "qci-deps" or f.role == "library":
            lib = {
                "type": "library",
                "bom-ref": f.id,
                "name": f.family,
                "evidence": {"occurrences": [{"location": f.evidence_path, "line": f.evidence_line}]},
                "properties": _remediation_properties(finding),
            }
            if f.parameter_set:
                lib["version"] = f.parameter_set
            if image := f.image_library:
                lib["properties"].extend([
                    {"name": "qci:imageArchive", "value": image.archive},
                    {"name": "qci:libraryAbi", "value": image.abi},
                    {"name": "qci:versionStatus", "value": "observed" if image.version else "unknown"},
                ])
                if image.version:
                    lib["version"] = image.version
                    lib["properties"].extend([
                        {"name": "qci:packageName", "value": image.package},
                        {"name": "qci:packageArchitecture", "value": image.architecture},
                        {"name": "qci:libraryPath", "value": image.library_path},
                        {"name": "qci:versionSource", "value": DPKG_STATUS.as_posix()},
                        {"name": "qci:packageOwnershipSource", "value": image.ownership_source},
                    ])
            purl = (f.notes or "").split()[0] if (f.notes or "").startswith("pkg:") else ""
            if purl:
                lib["purl"] = purl
            components.append(lib)
            continue
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f.id,
            "name": name,
            "description": f.recommendation or f.notes or f"{f.family} ({f.quantum_status.value})",
            "cryptoProperties": crypto,
            "evidence": {
                "occurrences": [{
                    "location": f.evidence_path,
                    "line": f.evidence_line,
                }]
            },
            "properties": [
                {"name": "qci:provenance", "value": origin},
                {"name": "qci:agility", "value": "config" if origin == "config" else "code"},
                *_remediation_properties(finding),
                *_tls_policy_properties(f),
                *([{"name": "qci:riskCategory", "value": risk_category}] if risk_category else []),
                {"name": "qci:quantum_status", "value": f.quantum_status.value},
                {"name": "qci:risk_category", "value": getattr(f, "risk_category", "") or ""},
                {"name": "qci:protocol", "value": f.parameter_set if (f.role or "") == "protocol" else ""},
                {"name": "qci:key_size", "value": str(f.parameter_set or "")},
                {"name": "qci:curve", "value": getattr(f, "curve", "") or ""},
                {"name": "qci:subject", "value": getattr(f, "subject", "") or ""},
                {"name": "qci:not_after", "value": getattr(f, "not_after", "") or ""},
                {"name": "qci:key_size", "value": str(f.parameter_set or "")},
                {"name": "qci:notes", "value": (f.notes or "")[:300]},
                {"name": "qci:quantum_resistance", "value": qr},
                {"name": "qci:confidence", "value": str(f.confidence)},
                {"name": "qci:priority_score", "value": str(getattr(f, "priority_score", 0))},
                {"name": "qci:migration_phase", "value": getattr(f, "migration_phase", "")},
                {"name": "qci:timeline", "value": "; ".join(getattr(f, "timeline_flags", []))},
            ],
        })

    components = _link_certificates(components, export_findings, reserve)
    dependencies = add_components_and_links(project_ref, components, rows_by_ref, reserve)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, inv.project + str(len(inv.findings)))}" if getattr(inv, "reproducible", False) else f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "properties": [{
                "name": "qci:scanVisibility",
                "value": json.dumps(build_visibility(getattr(inv, "scan_coverage", {}), inv.findings), separators=(",", ":")),
            }],
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "qci-pqc-scan",
                    "version": __version__,
                }]
            },
            "component": {
                "type": "application",
                "bom-ref": project_ref,
                "name": inv.project,
            },
        },
        "components": components,
        "dependencies": dependencies,
    }


def to_sarif(inv: Inventory) -> dict:
    """SARIF 2.1.0 output for CI integration."""
    results = []
    for f in inv.findings:
        level = "error" if f.quantum_status == QuantumStatus.VULNERABLE else "warning"
        results.append({
            "ruleId": f"qci/{f.family}",
            "level": level,
            "message": {"text": f"{f.family} ({f.quantum_status.value}) found"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.evidence_path},
                    "region": {"startLine": f.evidence_line or 1},
                }
            }],
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "qci-pqc-scan", "version": __version__}},
            "results": results,
        }],
    }



def role_summary(inv) -> str:
    """One line: key establishment and signatures, and whether they differ."""
    kex, sig = [], []
    for f in inv.findings:
        r = (f.role or "").lower()
        if r in ("kex", "kem"):
            kex.append(f)
        elif r in ("sign", "signature"):
            sig.append(f)
    def names(fs):
        return ", ".join(sorted({f.family for f in fs})) or "none"
    def status(fs):
        if any(f.quantum_status.value == "hybrid" for f in fs):
            return "hybrid"
        if any(f.quantum_status.value == "pqc" for f in fs):
            return "post-quantum"
        if fs:
            return "classical"
        return "not found"
    differ = status(kex) != status(sig) and (kex or sig)
    flag = " The two roles differ." if differ else ""
    return f"Key establishment: {status(kex)} ({names(kex)}). Signatures: {status(sig)} ({names(sig)}).{flag}"

def _ownership_cells(remediation: dict) -> str:
    cells = []
    for field in OWNERSHIP_FIELDS:
        value = html.escape(remediation[field] or "unassigned")
        source = remediation["ownership_sources"][field]
        title = f' title="{html.escape(source)}"' if source else ""
        cells.append(f"<td{title}>{value}</td>")
    status = remediation["ticket_status"].replace("_", " ").capitalize()
    if missing := remediation["missing_ticket_fields"]:
        labels = ", ".join(field.replace("_", " ") for field in missing)
        status += f" · Missing {labels}"
    cells.append(f"<td>{html.escape(status)}</td>")
    return "".join(cells)


def _finding_evidence_html(finding: Finding) -> str:
    snippet = f"<code>{html.escape(str(finding.evidence_snippet)[:120])}</code>"
    policy = finding.tls_policy
    if policy is None:
        return snippet
    return snippet + "<br>" + "<br>".join(html.escape(line) for line in tls_policy_details(policy))


def _visibility_html(visibility: dict) -> str:
    def table_rows(rows):
        return "".join(
            "<tr>" + "".join(f"<td>{html.escape(str(value))}</td>" for value in cells) + "</tr>"
            for cells in rows
        )

    statuses = {
        "inspected": "Inspected", "partially_inspected": "Partially inspected",
        "skipped": "Skipped", "unavailable": "Unavailable",
    }
    layers = table_rows(
        (row["label"], statuses[row["status"]], row["inputs_inspected"], row.get("reason", ""))
        for row in visibility["layers"]
    )
    labels = {row["id"]: row["label"] for row in visibility["layers"]}
    exclusions = table_rows(
        (labels[row["layer"]], row["path"], row["reason"]) for row in visibility["exclusions"]
    )
    settings = table_rows(
        (row["finding_id"], f"{row['path']}:{row['line'] or '?'}",
         f"{row['resource']}.{row['field']}", "Unresolved" if row["unresolved"] else row["resolution"].capitalize(),
         row["policy"] or row["reference"] or row["minimum_tls_version"] or "—",
         f"{row['value_path']}:{row['value_line'] or '?'}" if row["value_path"] else "—", row["reason"] or "")
        for row in visibility["infrastructure_settings"]
    )
    unresolved_count = sum(row["unresolved"] for row in visibility["infrastructure_settings"])
    inventories = table_rows((row["app_path"], row["file"]) for row in visibility["supplied_sboms"])
    return f"""
  <h2>Scan visibility</h2>
  <p>Checked-in policies describe file evidence. Runtime layers require deployment or live evidence.</p>
  <table><thead><tr><th>Layer</th><th>Status</th><th>Inputs inspected</th><th>Reason</th></tr></thead>
  <tbody>{layers}</tbody></table>
  <details><summary>Excluded inputs ({len(visibility["exclusions"])})</summary>
  <table><thead><tr><th>Layer</th><th>Evidence path or adapter</th><th>Reason</th></tr></thead>
  <tbody>{exclusions}</tbody></table></details>
  <details><summary>Infrastructure settings ({unresolved_count} unresolved)</summary>
  <table><thead><tr><th>Finding ID</th><th>Path and line</th><th>Setting</th><th>Result</th><th>Policy or reference</th>
  <th>Value location</th><th>Reason</th></tr></thead><tbody>{settings}</tbody></table></details>
  <details><summary>Supplied dependency SBOMs ({len(visibility["supplied_sboms"])})</summary>
  <table><thead><tr><th>Application directory</th><th>SBOM file</th></tr></thead>
  <tbody>{inventories}</tbody></table></details>
"""



def _lifetime_days(value: str) -> int:
    """Parse a duration like '7 years' into days. Empty is zero."""
    import re
    m = re.fullmatch(r"(\d+)\s*(year|month|day)s?", (value or "").strip().lower())
    if not m:
        return 0
    n = int(m.group(1))
    return n * {"year": 365, "month": 30, "day": 1}[m.group(2)]


def _harvest_rank(finding) -> tuple:
    """Longer-lived confidentiality first. Key exchange before signatures."""
    role = (getattr(finding, "role", "") or "").lower()
    role_rank = 0 if role in {"kem", "kex", "encrypt"} else 1 if role == "sign" else 2
    return (-_lifetime_days(getattr(finding, "data_lifetime", "")), role_rank)


def to_html(inv: Inventory, *, edges: list[dict] | None = None) -> str:
    """Self-contained HTML report."""
    findings_rows = ""
    for f in sorted(inv.findings, key=_harvest_rank):
        status_class = {
            QuantumStatus.VULNERABLE: "vulnerable",
            QuantumStatus.WEAK: "weak",
            QuantumStatus.PQC: "pqc",
            QuantumStatus.SAFE_SYMMETRIC: "safe",
        }.get(f.quantum_status, "")
        findings_rows += f"""
        <tr class="{status_class}">
            <td>{html.escape(str(f.id))}</td>
            <td>{html.escape(str(f.family))}</td>
            <td>{f.quantum_status.value}</td>
            <td>{html.escape(str(f.evidence_path))}:{f.evidence_line or '?'}</td>
            <td>{_finding_evidence_html(f)}</td>
            <td>{f.confidence:.1f}</td>
            {_ownership_cells(finding_remediation(f))}
        </tr>"""

    coverage_html = ""
    for axis, score in inv.coverage.items():
        coverage_html += f"<li><strong>{axis}</strong>: {score.recognised}/{score.total} recognised ({score.recall:.0%})</li>"

    # Priority with reasons
    priority_html = ""
    for f in sorted(inv.priority_findings, key=lambda x: -getattr(x, "priority_score", 0))[:10]:
        reasons = ", ".join(getattr(f, "priority_reasons", [])[:2]) or f.quantum_status.value
        priority_html += f"<li><strong>{html.escape(str(f.family))}</strong> in {html.escape(str(f.evidence_path))}:{f.evidence_line} — {html.escape(str(reasons))}</li>"

    # Actionable tables
    compliance_rows = ""
    timeline_rows = ""
    rec_rows = ""
    for f in inv.findings:
        if getattr(f, "compliance_note", ""):
            compliance_rows += f"<tr><td>{html.escape(str(f.family))}</td><td>{html.escape(str(f.evidence_path))}:{f.evidence_line}</td><td>{html.escape(str(f.compliance_note))}</td></tr>"
        if getattr(f, "timeline_flags", []):
            timeline_rows += f"<tr><td>{html.escape(str(f.family))}</td><td>{html.escape(str(f.evidence_path))}:{f.evidence_line}</td><td>{html.escape('; '.join(f.timeline_flags))}</td></tr>"
        if getattr(f, "recommendation", ""):
            rec_rows += f"<tr><td>{html.escape(str(f.family))}</td><td>{html.escape(str(getattr(f, 'parameter_set', '') or '-'))}</td><td>{html.escape(str(f.recommendation))}</td></tr>"

    compliance_html = f"<table><thead><tr><th>Family</th><th>Location</th><th>Compliance note</th></tr></thead><tbody>{compliance_rows or '<tr><td colspan=3>None</td></tr>'}</tbody></table>" if compliance_rows else "<p>No compliance notes.</p>"
    timeline_html = f"<table><thead><tr><th>Family</th><th>Location</th><th>Timeline flags</th></tr></thead><tbody>{timeline_rows or '<tr><td colspan=3>None</td></tr>'}</tbody></table>" if timeline_rows else "<p>No timeline flags.</p>"
    rec_html = f"<table><thead><tr><th>Family</th><th>Parameter set</th><th>Recommendation</th></tr></thead><tbody>{rec_rows or '<tr><td colspan=3>None</td></tr>'}</tbody></table>" if rec_rows else "<p>No specific recommendations.</p>"

    b = inv.readiness_breakdown or {}
    breakdown_html = f"""
    <table style="width:auto">
      <tr><td>Formula</td><td><code>{b.get('formula', '')}</code></td></tr>
      <tr><td>Shor-vulnerable findings</td><td>{b.get('vulnerable_count', 0)} × 15 = −{b.get('penalty_vulnerable', 0)}</td></tr>
      <tr><td>Classically weak findings</td><td>{b.get('weak_count', 0)} × 5 = −{b.get('penalty_weak', 0)}</td></tr>
      <tr><td>PQC findings</td><td>{b.get('pqc_count', 0)} × 2 = +{b.get('bonus_pqc', 0)}</td></tr>
      <tr><td>Raw → clamped</td><td>{b.get('raw', inv.readiness_score)} → <strong>{inv.readiness_score}</strong></td></tr>
    </table>
    """

    # Policy / accepted-risk section
    pr = getattr(inv, "policy_result", None) or {}
    if pr:
        viol_rows = "".join(
            f"<tr class='vulnerable'><td>{html.escape(str(v.get('family','')))}</td><td>{html.escape(str(v.get('status','')))}</td>"
            f"<td>{html.escape(str(v.get('path','')))}:{v.get('line','')}</td><td>{html.escape(str(v.get('reason','')))}</td></tr>"
            for v in pr.get("violations", [])
        ) or "<tr><td colspan=4>None</td></tr>"
        waived_rows = "".join(
            f"<tr><td>{html.escape(str(w.get('family','')))}</td><td>{html.escape(str(w.get('key','')))}</td><td>{html.escape(str(w.get('justification','')))}</td></tr>"
            for w in pr.get("waived", [])
        ) or "<tr><td colspan=3>None</td></tr>"
        status = "PASS" if pr.get("passed") else "FAIL"
        policy_html = f"""
  <h2>Policy & Accepted Risk</h2>
  <p>Result: <strong>{status}</strong> — {len(pr.get('violations', []))} violations, {len(pr.get('waived', []))} waived</p>
  <h3>Violations</h3>
  <table><thead><tr><th>Family</th><th>Status</th><th>Location</th><th>Reason</th></tr></thead>
  <tbody>{viol_rows}</tbody></table>
  <h3>Waived (accepted risk)</h3>
  <table><thead><tr><th>Family</th><th>Key</th><th>Justification</th></tr></thead>
  <tbody>{waived_rows}</tbody></table>
"""
    else:
        policy_html = ""

    # Dependency → crypto capability section
    dep_findings = [
        f for f in inv.findings
        if getattr(f, "source_scanner", "") == "qci-deps" or (f.role or "") == "dependency"
    ]
    if dep_findings:
        dep_rows = "".join(
            f"<tr class='{f.quantum_status.value}'><td>{html.escape(str(f.family))}</td>"
            f"<td>{f.quantum_status.value}</td><td>{html.escape(str(f.evidence_path))}</td>"
            f"<td><code>{html.escape(str(f.evidence_snippet or '')[:80])}</code></td>"
            f"<td>{html.escape(str(f.notes or ''))}</td></tr>"
            for f in dep_findings
        )
        deps_html = f"""
  <h2>Dependency → Crypto Capabilities</h2>
  <p>Known libraries mapped to cryptographic capability. Confirm versions before relying on PQC support.</p>
  <table>
    <thead><tr><th>Library</th><th>Status</th><th>Manifest</th><th>Match</th><th>Capability</th></tr></thead>
    <tbody>{dep_rows}</tbody>
  </table>
"""
    else:
        deps_html = """
  <h2>Dependency → Crypto Capabilities</h2>
  <p>No known dependency manifests matched (requirements.txt, package.json, go.mod, pom.xml, …).</p>
"""

    if edges is None:
        edges = link(inv.findings, Path(inv.project or "app"), discover_boundaries=False)
    graph_rows = []
    for edge in edges[:200]:
        attribution = edge.get("library_attribution") or edge.get("image_library_evidence")
        version = "—"
        if attribution:
            version = attribution["version_status"]
            if attribution["version"]:
                version = f"{attribution['version']} ({version})"
        cells = (edge["app"], edge["library"] or "—", version, edge["finding"])
        columns = "".join(f"<td>{html.escape(str(value))}</td>" for value in cells)
        path = html.escape(str(edge["path"]))
        graph_rows.append(f"<tr>{columns}<td><code>{path}</code></td></tr>")
    graph_body = "".join(graph_rows) or "<tr><td colspan=5>No edges</td></tr>"
    graph_html = f"""
  <h2>Dependency graph</h2>
  <p>Application labels use the nearest package or build manifest or an explicitly scoped SBOM. Findings without a boundary use the scan root.</p>
  <table><thead><tr><th>App</th><th>Library</th><th>Library version evidence</th><th>Finding</th><th>Path</th></tr></thead>
  <tbody>{graph_body}</tbody></table>
"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>QCI PQC Readiness Report – {html.escape(str(inv.project))}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; background: #f8f9fa; }}
.container {{ max-width: 1100px; margin: auto; background: white; padding: 2rem; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,.1); }}
h1 {{ color: #1a1a2e; }}
.score {{ font-size: 2.5rem; font-weight: bold; color: #0066cc; }}
table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; font-size: 0.9rem; }}
th {{ background: #f1f3f5; }}
.vulnerable {{ background: #ffe6e6; }}
.weak {{ background: #fff3e0; }}
.pqc {{ background: #e8f5e9; }}
.safe {{ background: #f0f7ff; }}
code {{ background: #f4f4f4; padding: 2px 4px; border-radius: 3px; }}
.footer {{ margin-top: 2rem; font-size: 0.8rem; color: #666; }}
</style>
</head>
<body>
<div class="container">
  <h1>Quantum Core Institute – PQC Readiness Report</h1>
  <p>Project: <strong>{html.escape(str(inv.project))}</strong></p>
  <p>Scanners: {', '.join(inv.scanners_used) or 'qci-pattern'}</p>
  <p>Readiness Score: <span class="score">{"not scored" if inv.readiness_score is None else inv.readiness_score}</span> / 100</p>

  <h2>Roles</h2>\n<p>{html.escape(role_summary(inv))}</p>
  {_visibility_html(build_visibility(getattr(inv, "scan_coverage", {}), inv.findings))}\n<h2>Coverage</h2>\n<p>Files encountered in the source pass: {getattr(inv, 'scan_coverage', {}).get('files_read', 0)}. Skipped: {len(getattr(inv, 'scan_coverage', {}).get('skipped', []))}.</p>\n<h2>Artifact score</h2>\n<p>Separate from source. Not blended.</p>\n<h2>Score Breakdown</h2>
  {breakdown_html}

  {policy_html}

  {deps_html}

  <h2>Accuracy Calibration (golden corpus)</h2>
  <p>Measured against the labeled test corpus. Higher precision = fewer false positives; higher recall = fewer missed findings.</p>
  <ul>
    <li>Precision: <strong>{getattr(inv, 'calibration', {}).get('precision', 'n/a')}</strong></li>
    <li>Recall: <strong>{getattr(inv, 'calibration', {}).get('recall', 'n/a')}</strong></li>
    <li>True positives: {getattr(inv, 'calibration', {}).get('true_positives', 'n/a')}</li>
    <li>False positives (negative files): {getattr(inv, 'calibration', {}).get('false_positives', 'n/a')}</li>
    <li>False negatives: {getattr(inv, 'calibration', {}).get('false_negatives', 'n/a')}</li>
  </ul>
  <ul>{coverage_html or '<li>No coverage data</li>'}</ul>
  <p><em>These numbers reflect recognition of a small embedded form catalogue, not absolute recall of all cryptography.</em></p>

  <h2>Priority Findings (with reasons)</h2>
  <ul>{priority_html or '<li>None</li>'}</ul>

  <h2>Compliance & Library Notes</h2>
  <p>Flags pre-standard names (Kyber/Dilithium) vs FIPS 203/204/205.</p>
  {compliance_html}

  <h2>Timeline Flags (NIST IR 8547 + federal dates)</h2>
  {timeline_html}

  <h2>Algorithm & Parameter Recommendations</h2>
  {rec_html}

  <h2>NIST-Aligned Migration Notes</h2>
  <p>Findings are tagged with a suggested phase. Full guide: <code>docs/NIST-PQC-Migration-Guide.md</code>.</p>
  <ul>
    <li><strong>Phase 1</strong> — Inventory (this report + CBOM)</li>
    <li><strong>Phase 2</strong> — Prioritize (see Priority Findings above)</li>
    <li><strong>Phase 3</strong> — Select algorithms (ML-KEM-768, ML-DSA-65, SLH-DSA)</li>
    <li><strong>Phase 4–5</strong> — Design for agility & implement</li>
    <li><strong>Phase 6–7</strong> — Deploy hybrids then retire classical public-key</li>
  </ul>

  {graph_html}
  <h2>All Findings ({len(inv.findings)})</h2>
  <table>
    <thead><tr><th>ID</th><th>Family</th><th>Status</th><th>Location</th><th>Snippet</th><th>Conf.</th><th>Owner</th><th>System</th><th>Data lifetime</th><th>Ticket readiness</th></tr></thead>
    <tbody>{findings_rows or '<tr><td colspan="10">No findings</td></tr>'}</tbody>
  </table>

  <div class="footer">
    Generated by qci-pqc-scan " + __version__ + " · Catalogue scoring inspired by ShorList (CC BY 4.0)<br>
    This is an MVP. Findings should be reviewed. Not a complete inventory.
  </div>
</div>
</body>
</html>"""



def to_migration(inv) -> str:
    """What is still classical, what is hybrid, what is post-quantum."""
    groups = {"classical": [], "hybrid": [], "post-quantum": [], "symmetric": []}
    for f in inv.findings:
        st = f.quantum_status.value
        if st in ("vulnerable", "weak"):
            groups["classical"].append(f)
        elif st == "hybrid":
            groups["hybrid"].append(f)
        elif st == "pqc":
            groups["post-quantum"].append(f)
        elif st == "safe_symmetric":
            groups["symmetric"].append(f)
    lines = ["# Migration record", "",
             "What the scan found. It does not change code.", "",
             "## Roles", "",
             role_summary(inv), "",
             "Key establishment and signatures are named apart. If they differ, the line says so.", "",
             "CISA notes that most product categories have post-quantum key establishment and not yet post-quantum signatures. The roles above say which this codebase has.",
             "Source: CISA, Product Categories for Technologies That Use Post-Quantum Cryptography Standards, January 2026.", ""]
    for name, items in groups.items():
        lines.append(f"## {name.title()} ({len(items)})")
        lines.append("")
        if not items:
            lines.append("None.")
            lines.append("")
            continue
        for f in items:
            role = f" [{f.role}]" if f.role else ""
            lines.append(f"- {f.family}{role} — {f.evidence_path}:{f.evidence_line or '?'}")
        lines.append("")
    lines.append("Symmetric algorithms are not a quantum emergency. They are listed so the record is complete.")
    return "\n".join(lines) + "\n"


def write_reports(
    inv: Inventory, out_dir: Path, *,
    scan_root: Path | None = None, edges: list[dict] | None = None,
):
    out_dir.mkdir(parents=True, exist_ok=True)
    if edges is None and scan_root is not None:
        edges = link(inv.findings, scan_root)
    (out_dir / "cbom.json").write_text(json.dumps(to_cyclonedx(inv, edges=edges), indent=2))
    (out_dir / "results.sarif").write_text(json.dumps(to_sarif(inv), indent=2))
    coverage = {**inv.scan_coverage, "visibility": build_visibility(getattr(inv, "scan_coverage", {}), inv.findings)}
    (out_dir / "scan-coverage.json").write_text(json.dumps(coverage, indent=2) + "\n")
    if edges is not None:
        (out_dir / "graph.json").write_text(json.dumps(edges, indent=2) + "\n")
    (out_dir / "report.html").write_text(to_html(inv, edges=edges))
    (out_dir / "MIGRATION.md").write_text(to_migration(inv))
