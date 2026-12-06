"""Inventory AWS KMS key specs and listener TLS policies from static Terraform configuration."""

import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from hcl2 import parses
from hcl2.rules.base import AttributeRule, BlockRule
from hcl2.utils import SerializationOptions
from lark.exceptions import LarkError

from .coverage import inspected, skip, used
from .models import Finding, QuantumStatus, TlsPolicyEvidence

_OPTIONS = SerializationOptions(with_comments=False)
_REGION = re.compile(r"[a-z]{2,4}(?:-[a-z0-9]+)+-[0-9]+")
_PROVIDER = re.compile(r"\$\{aws(?:\.([A-Za-z_][\w-]*))?\}")
_RSA_SPEC = re.compile(r"RSA_(2048|3072|4096)")

_KMS_BLOCKS = {("provider", '"aws"'), ("resource", '"aws_kms_key"')}
_LISTENER_BLOCKS = {("locals",), ("resource", '"aws_lb_listener"'), ("resource", '"aws_alb_listener"')}
_LISTENER_TYPES = re.compile(r"\baws_(?:al)?lb_listener\b")
_REFERENCE = re.compile(r"\$\{((?:local|var)\.[A-Za-z_][\w-]*)\}")
# Exact policy names with identical protocol support in the ALB and NLB tables.
_POLICY_MINIMUM = {
    "ELBSecurityPolicy-2016-08": "TLSv1.0",
    "ELBSecurityPolicy-TLS-1-1-2017-01": "TLSv1.1",
    "ELBSecurityPolicy-TLS-1-2-2017-01": "TLSv1.2",
    "ELBSecurityPolicy-TLS-1-2-Ext-2018-06": "TLSv1.2",
    "ELBSecurityPolicy-TLS13-1-0-2021-06": "TLSv1.0",
    "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09": "TLSv1.0",
    "ELBSecurityPolicy-TLS13-1-1-2021-06": "TLSv1.1",
    "ELBSecurityPolicy-TLS13-1-2-2021-06": "TLSv1.2",
    "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09": "TLSv1.2",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06": "TLSv1.2",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09": "TLSv1.2",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06": "TLSv1.2",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09": "TLSv1.2",
    "ELBSecurityPolicy-TLS13-1-2-Res-2021-06": "TLSv1.2",
    "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09": "TLSv1.2",
    "ELBSecurityPolicy-TLS13-1-3-2021-06": "TLSv1.3",
    "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09": "TLSv1.3",
}
_AWS_PROTOCOL_TABLES = {
    "HTTPS": "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html",
    "TLS": "https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html",
}


@dataclass
class _Block:
    path: Path
    lines: list[str]
    line: int
    attributes: dict[str, AttributeRule]

    def value(self, name: str, default: object = None) -> object:
        attribute = self.attributes.get(name)
        return attribute.expression.serialize(_OPTIONS) if attribute is not None else default

    def source_line(self, name: str) -> int:
        attribute = self.attributes.get(name)
        return attribute.to_lark().meta.line if attribute is not None else self.line


def _literal(value: object) -> str:
    match = re.fullmatch(r'"([A-Za-z0-9_-]+)"', value) if isinstance(value, str) else None
    return match[1] if match else ""


def _read_blocks(
    path: Path, text: str, kinds: set[tuple[str, ...]],
) -> Iterator[tuple[list[str], _Block]]:
    lines = text.splitlines()
    for node in parses(text, discard_comments=True).body.children:
        if isinstance(node, BlockRule):
            labels = [label.serialize(_OPTIONS) for label in node.labels]
            if tuple(labels[:2]) not in kinds:
                continue
            attributes = {
                attr.identifier.serialize(_OPTIONS): attr
                for attr in node.body.children
                if isinstance(attr, AttributeRule)
            }
            yield labels, _Block(path, lines, node.to_lark().meta.line, attributes)


def _key_finding(block: _Block, root: Path, providers: dict[str, list[str]]) -> Finding | None:
    spec = _literal(block.value("customer_master_key_spec", '"SYMMETRIC_DEFAULT"'))
    line = block.source_line("customer_master_key_spec")
    if rsa := _RSA_SPEC.fullmatch(spec):
        family, param, role, status = "RSA", rsa[1], "key", QuantumStatus.VULNERABLE
        note = f"Explicit AWS KMS key spec {spec}."
    elif spec == "SYMMETRIC_DEFAULT" and _literal(block.value("key_usage", '"ENCRYPT_DECRYPT"')) == "ENCRYPT_DECRYPT":
        reference = block.value("provider", "${aws}")
        provider = _PROVIDER.fullmatch(reference) if isinstance(reference, str) else None
        regions = providers.get(provider[1] or "", []) if provider else []
        region = _literal(block.value("region")) if "region" in block.attributes else (
            regions[0] if len(regions) == 1 else ""
        )
        if not _REGION.fullmatch(region):
            family, param, role, status = "AWS-KMS-Symmetric-Default", spec, "config", QuantumStatus.UNKNOWN
            note = "AWS KMS symmetric default. Region unresolved: AES-256-GCM outside China Regions or SM4-128 in China Regions."
        elif region.startswith("cn-"):
            family, param, role, status = "SM4", "128", "encrypt", QuantumStatus.SAFE_SYMMETRIC
            note = f"AWS KMS symmetric default for the configured China Region {region}."
        else:
            family, param, role, status = "AES", "256-GCM", "encrypt", QuantumStatus.SAFE_SYMMETRIC
            note = f"AWS KMS symmetric default for the configured Region {region}."
    else:
        return None
    return Finding(
        id="KMS",
        evidence_path=str(block.path.relative_to(root)),
        evidence_line=line,
        evidence_snippet=block.lines[line - 1].strip()[:200],
        family=family,
        parameter_set=param,
        role=role,
        quantum_status=status,
        source_scanner="qci-kms-config",
        confidence=0.95 if status != QuantumStatus.UNKNOWN else 0.8,
        notes=note,
    )


def inspect_kms(root: Path, files: dict[Path, str]) -> Iterator[Finding]:
    modules: dict[Path, list[Path]] = defaultdict(list)
    candidates = {p.parent for p, text in files.items() if re.search(r"\baws_kms_key\b", text)}
    for path in files:
        if path.parent in candidates:
            modules[path.parent].append(path)
    for paths in modules.values():
        unsupported = [
            p for p in paths if p.name.endswith((".tf.json", "_override.tf")) or p.name == "override.tf"
        ]
        if unsupported:
            for path in unsupported:
                skip(str(path.relative_to(root)), "Terraform JSON or override file prevents static KMS resolution", layer="infrastructure")
            continue

        providers: dict[str, list[str]] = defaultdict(list)
        keys = []
        for path in paths:
            try:
                blocks = list(_read_blocks(path, files[path], _KMS_BLOCKS))
            except (LarkError, RuntimeError):
                skip(str(path.relative_to(root)), "Terraform file could not be parsed for KMS inventory", layer="infrastructure")
                break
            inspected("infrastructure", path.relative_to(root).as_posix())
            for labels, block in blocks:
                if labels[0] == "provider":
                    alias = _literal(block.value("alias"))
                    if alias or "alias" not in block.attributes:
                        providers[alias].append(_literal(block.value("region")))
                else:
                    keys.append(block)
        else:
            for block in keys:
                if finding := _key_finding(block, root, providers):
                    used("terraform-kms")
                    yield finding


def _local_value(value: object, locals_by_name: dict[str, list[_Block]]) -> tuple[str, _Block | None, str]:
    """Resolve only literal strings and unambiguous local chains within one module."""
    seen = set()
    origin, field = None, ""
    while isinstance(value, str) and (reference := _REFERENCE.fullmatch(value)):
        namespace, name = reference[1].split(".", 1)
        candidates = locals_by_name.get(name, ())
        if namespace != "local" or name in seen or len(candidates) != 1:
            return "", None, ""
        seen.add(name)
        origin, field = candidates[0], name
        value = origin.value(field)
    return _literal(value), origin, field


def _listener_finding(
    resource: str, block: _Block, root: Path, locals_by_name: dict[str, list[_Block]], uncertain_module: bool,
) -> Finding | None:
    protocol, _, _ = _local_value(block.value("protocol"), locals_by_name)
    if protocol not in _AWS_PROTOCOL_TABLES:
        return None

    field = "ssl_policy"
    raw = block.value(field)
    line = block.source_line(field) if field in block.attributes else block.source_line("protocol")
    path = block.path.relative_to(root).as_posix()
    reference = _REFERENCE.fullmatch(raw) if isinstance(raw, str) else None
    policy, origin, attribute = _local_value(raw, locals_by_name)
    if uncertain_module:
        policy, origin = "", None
        reason = "The module has an unsupported or unreadable Terraform file that could affect the listener policy."
    elif field not in block.attributes:
        reason = "The listener omits ssl_policy. The provider default is not evaluated."
    elif not policy:
        reason = "The policy value could not be resolved from checked-in literals and locals."
    elif policy not in _POLICY_MINIMUM:
        reason = "The policy is named, but its minimum TLS version is outside the verified AWS policy mapping."
    else:
        reason = None

    floor = _POLICY_MINIMUM.get(policy)
    weak = floor in {"TLSv1.0", "TLSv1.1"}
    evidence = TlsPolicyEvidence(
        resource=resource, field=field, listener_protocol=protocol,
        resolution=("resolved" if origin else "declared") if policy else "unknown",
        policy=policy or None, reference=reference[1] if reference else None,
        value_path=(origin.path.relative_to(root).as_posix() if origin else path) if policy else None,
        value_line=(origin.source_line(attribute) if origin else line) if policy else None,
        minimum_tls_version=floor, protocol_source=_AWS_PROTOCOL_TABLES[protocol] if floor else None,
        reason=reason,
    )
    note = reason or f"AWS documents a minimum of {floor} for the configured policy {policy}."
    return Finding(
        id="ELB-TLS", evidence_path=path, evidence_line=line, evidence_snippet=block.lines[line - 1].strip()[:200],
        family="AWS-ELB-TLS-Policy", parameter_set=policy or None,
        role="tls-policy", quantum_status=QuantumStatus.WEAK if weak else QuantumStatus.UNKNOWN,
        classical_weak=weak, source_scanner="qci-terraform-tls", confidence=0.95 if policy else 0.8,
        notes=f"{resource}.{field}: {note}", tls_policy=evidence,
    )


def inspect_listeners(root: Path, files: dict[Path, str]) -> Iterator[Finding]:
    """Inventory AWS listener policies without evaluating provider defaults or deployment inputs."""
    candidates = {p.parent for p, text in files.items() if _LISTENER_TYPES.search(text)}
    modules: dict[Path, list[Path]] = defaultdict(list)
    for path in files:
        if path.parent in candidates:
            modules[path.parent].append(path)

    for paths in modules.values():
        locals_by_name: dict[str, list[_Block]] = defaultdict(list)
        listeners = []
        uncertain_module = False
        for path in paths:
            name = path.name.lower()
            if name.endswith((".tf.json", "_override.tf")) or name == "override.tf":
                skip(path.relative_to(root).as_posix(), "Terraform JSON or override file can affect listener TLS policy", layer="infrastructure")
                uncertain_module = True
                continue
            try:
                blocks = list(_read_blocks(path, files[path], _LISTENER_BLOCKS))
            except (LarkError, RuntimeError):
                skip(path.relative_to(root).as_posix(), "Terraform file could not be parsed for listener TLS policy", layer="infrastructure")
                uncertain_module = True
                continue
            inspected("infrastructure", path.relative_to(root).as_posix())
            for labels, block in blocks:
                if labels == ["locals"]:
                    for name in block.attributes:
                        locals_by_name[name].append(block)
                elif len(labels) == 3 and (name := _literal(labels[2])):
                    listeners.append((f"{_literal(labels[1])}.{name}", block))

        for resource, block in listeners:
            if finding := _listener_finding(resource, block, root, locals_by_name, uncertain_module):
                used("terraform-tls")
                yield finding
