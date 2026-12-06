"""Inventory AWS KMS key specs using literal Terraform configuration."""

import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from hcl2 import parses
from hcl2.rules.base import AttributeRule, BlockRule
from hcl2.utils import SerializationOptions
from lark.exceptions import LarkError

from .coverage import skip, used
from .models import Finding, QuantumStatus

_OPTIONS = SerializationOptions(with_comments=False)
_REGION = re.compile(r"[a-z]{2,4}(?:-[a-z0-9]+)+-[0-9]+")
_PROVIDER = re.compile(r"\$\{aws(?:\.([A-Za-z_][\w-]*))?\}")
_RSA_SPEC = re.compile(r"RSA_(2048|3072|4096)")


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


def _read_blocks(path: Path, text: str) -> Iterator[tuple[list[str], _Block]]:
    lines = text.splitlines()
    for node in parses(text, discard_comments=True).body.children:
        if isinstance(node, BlockRule):
            labels = [label.serialize(_OPTIONS) for label in node.labels]
            if labels[:2] not in (["provider", '"aws"'], ["resource", '"aws_kms_key"']):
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
                skip(str(path.relative_to(root)), "Terraform JSON or override file prevents static KMS resolution")
            continue

        providers: dict[str, list[str]] = defaultdict(list)
        keys = []
        for path in paths:
            try:
                blocks = list(_read_blocks(path, files[path]))
            except (LarkError, RuntimeError):
                skip(str(path.relative_to(root)), "Terraform file could not be parsed for KMS inventory")
                break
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
