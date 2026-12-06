"""Inventory explicit strongSwan IKE and IPsec proposal algorithms."""

import re
from collections.abc import Iterator
from pathlib import Path

from .models import Finding, QuantumStatus

_SWANCTL_DIRECTIVES = {"proposals", "esp_proposals", "ah_proposals"}
_IPSEC_DIRECTIVES = {"ike", "esp", "ah"}
_AES = re.compile(r"aes(128|192|256)(cbc|ctr|gcm(?:8|12|16)|ccm(?:8|12|16))?")
_MODP = re.compile(r"modp(768|1024|1536|2048|3072|4096|6144|8192)")
_INTEGRITY = re.compile(r"(?:sha(1|256|384|512)|sha2_(256|384|512))(?:_96)?")
_PROPOSAL = re.compile(r"[a-zA-Z0-9_!,\s-]+")


def _component(token: str) -> tuple[str, str, str, QuantumStatus, bool] | None:
    if token == "3des":
        return "3DES", "CBC", "cipher", QuantumStatus.WEAK, True
    if token == "chacha20poly1305":
        return "ChaCha20-Poly1305", "ChaCha20-Poly1305", "cipher", QuantumStatus.SAFE_SYMMETRIC, False
    if token == "aes":
        return "AES", "128-CBC", "cipher", QuantumStatus.SAFE_SYMMETRIC, False
    if match := _AES.fullmatch(token):
        bits, variant = match.groups()
        mode = (variant or "cbc")[:3].upper()
        return "AES", f"{bits}-{mode}", "cipher", QuantumStatus.SAFE_SYMMETRIC, False
    if match := _INTEGRITY.fullmatch(token):
        digest = match.group(1) or match.group(2)
        return "HMAC", f"SHA-{digest}", "mac", QuantumStatus.SAFE_SYMMETRIC, False
    if match := _MODP.fullmatch(token):
        bits = match.group(1)
        status = QuantumStatus.VULNERABLE
        return "DH", bits, "kex", status, int(bits) < 2048
    if token in {"curve25519", "x25519"}:
        return "X25519", "X25519", "kex", QuantumStatus.VULNERABLE, False
    return None


def inspect_proposals(path: Path, root: Path, lines: list[str]) -> Iterator[Finding]:
    rel = path.relative_to(root)
    directory_parts = (root.name, *rel.parts[:-1])
    if path.name == "swanctl.conf" or (path.suffix == ".conf" and "swanctl" in directory_parts):
        directives = _SWANCTL_DIRECTIVES
    elif path.name == "ipsec.conf" or (path.suffix == ".conf" and "ipsec.d" in directory_parts):
        directives = _IPSEC_DIRECTIVES
    else:
        return

    for line_no, line in enumerate(lines, 1):
        directive, separator, value = line.partition("#")[0].partition("=")
        if not separator or directive.strip() not in directives:
            continue
        value = value.strip()
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        if not _PROPOSAL.fullmatch(value):
            continue
        tokens = dict.fromkeys(token.strip().rstrip("!") for token in re.split("[,-]", value.lower()))
        for token in tokens:
            component = _component(token)
            if component is None:
                continue
            family, parameter, role, status, weak = component
            yield Finding(
                id="IPSEC",
                evidence_path=str(rel),
                evidence_line=line_no,
                evidence_snippet=line.strip()[:200],
                family=family,
                parameter_set=parameter,
                role=role,
                quantum_status=status,
                classical_weak=weak,
                source_scanner="qci-ipsec",
                confidence=0.95,
                notes=f"strongSwan {directive.strip()} proposal includes {token}",
            )
