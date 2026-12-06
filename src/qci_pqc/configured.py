"""Inventory selected algorithms and parameters in static configuration."""

import re
from collections.abc import Iterator
from pathlib import Path

from .models import Finding, QuantumStatus
from .source_text import blank_non_code

_TLS_GROUPS = {
    "X25519": ("X25519", "kex", QuantumStatus.VULNERABLE),
    "X25519MLKEM768": ("X25519MLKEM768", "kem", QuantumStatus.HYBRID),
    "SECP256R1MLKEM768": ("SecP256r1MLKEM768", "kem", QuantumStatus.HYBRID),
    "SECP384R1MLKEM1024": ("SecP384r1MLKEM1024", "kem", QuantumStatus.HYBRID),
    "P-384": ("ECC-P-384", "kex", QuantumStatus.VULNERABLE),
}
_OPENSSL_ALIASES = {"SECP384R1": "P-384"}
_GO_GROUPS = {family: name for name, (family, _, _) in _TLS_GROUPS.items()}
_GO_IMPORT = re.compile(r"(?m)^[ \t]*(?P<keyword>import)\s*(?:\((?P<block>[^)]*)\)|(?P<single>[^\n;]+))")
_GO_TLS_IMPORT = re.compile(r"""(?m)^[ \t]*(?:([A-Za-z_]\w*)[ \t]+)?(["`])crypto/tls\2[ \t]*;?[ \t]*$""")
_OPENSSL_GROUPS = re.compile(r"^\s*(?:Groups|Curves)\s*=\s*(.+)", re.I)
_SSH_CIPHERS = re.compile(r"^\s*Ciphers(?:\s*=\s*|\s+)(.+)", re.I)
_SSH_AES_CBC = re.compile(r"aes(128|192|256)-cbc", re.I)
_OPENSSL_SECTION = re.compile(r"\[\s*(.*?)\s*\]")
_OPENSSL_DEFAULT_BITS = re.compile(r"default_bits\s*=\s*(.*)")
_YAML_HEADER = re.compile(r"[A-Za-z0-9_.-]+:\s*")
_SIGNING_CURVE = re.compile(r"""algorithm:\s*(["']?)ecdsa-p(256|384|521)\1""", re.I)


def _request_key_bits(lines: list[str]) -> tuple[int, str] | None:
    section = ""
    found = None
    for line_no, line in enumerate(lines, 1):
        code = line.partition("#")[0].strip()
        if header := _OPENSSL_SECTION.fullmatch(code):
            section = header[1]
        elif section == "req" and (setting := _OPENSSL_DEFAULT_BITS.fullmatch(code)):
            bits = setting[1].strip().strip('"')
            found = (line_no, bits) if re.fullmatch(r"[1-9][0-9]{2,4}", bits) else None
    return found


def _signing_curves(lines: list[str]) -> Iterator[tuple[int, str]]:
    in_signers = in_signer = False
    signer_indent = field_indent = None
    for line_no, line in enumerate(lines, 1):
        code = line.partition("#")[0].rstrip()
        if not code:
            continue
        field = code.lstrip()
        indent = len(code) - len(field)
        if indent == 0:
            in_signers = field == "signers:"
            signer_indent = None
            in_signer = False
        elif in_signers:
            if signer_indent is None:
                signer_indent = indent
            if indent == signer_indent:
                in_signer = bool(_YAML_HEADER.fullmatch(field))
                field_indent = None
            elif in_signer and indent > signer_indent:
                if field_indent is None:
                    field_indent = indent
                if indent == field_indent and (algorithm := _SIGNING_CURVE.fullmatch(field)):
                    yield line_no, f"P-{algorithm[2]}"


def _go_curve_preferences(text: str) -> Iterator[tuple[int, str]]:
    if "CurvePreferences" not in text or "crypto/tls" not in text:
        return
    source = blank_non_code(text, comments_only=True)
    code = blank_non_code(text)
    aliases = set()
    for declaration in _GO_IMPORT.finditer(source):
        if code[declaration.start("keyword")] == " ":
            continue
        imports = declaration["single"] or declaration["block"] or ""
        aliases.update(match[1] or "tls" for match in _GO_TLS_IMPORT.finditer(imports))
    aliases.discard("_")
    for alias in sorted(aliases):
        selector = rf"{re.escape(alias)}\s*\.\s*"
        config = re.compile(rf"(?<![\w.]){selector}Config\s*\{{")
        field = re.compile(rf"\bCurvePreferences\s*:\s*\[\s*\]\s*{selector}CurveID\s*\{{(?P<groups>[^{{}}]*)\}}|[{{}}]")
        group = re.compile(rf"\s*{selector}(\w+)\s*(?:,|$)")
        for literal in config.finditer(code):
            depth = 1
            for item in field.finditer(code, literal.end()):
                token = item[0]
                if token == "{":
                    depth += 1
                elif token == "}":
                    depth -= 1
                    if depth == 0:
                        break
                elif depth == 1:
                    offset = item.start("groups")
                    for entry in re.finditer(r"[^,]+,?", item["groups"]):
                        curve = group.fullmatch(entry[0])
                        if curve and curve[1] in _GO_GROUPS:
                            line_no = code.count("\n", 0, offset + entry.start() + curve.start(1)) + 1
                            yield line_no, _GO_GROUPS[curve[1]]


def inspect_preferences(path: Path, root: Path, text: str, lines: list[str]) -> Iterator[Finding]:
    rel = path.relative_to(root)

    def finding(
        line_no: int, family: str, param: str, role: str, status: QuantumStatus, parser: str,
        *, weak: bool = False, notes: str = "",
    ) -> Finding:
        return Finding(
            id="CONFIGURED",
            evidence_path=str(rel),
            evidence_line=line_no,
            evidence_snippet=lines[line_no - 1].strip()[:200],
            family=family,
            parameter_set=param,
            role=role,
            quantum_status=status,
            classical_weak=weak or status == QuantumStatus.WEAK,
            source_scanner=parser,
            confidence=0.95,
            notes=notes,
        )

    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        for line_no, curve in _signing_curves(lines):
            yield finding(line_no, "ECDSA", curve, "sign", QuantumStatus.VULNERABLE, "qci-pattern")

    if suffix in {".cnf", ".conf"} and (default_bits := _request_key_bits(lines)):
        line_no, bits = default_bits
        yield finding(
            line_no, "RSA", bits, "keygen", QuantumStatus.VULNERABLE, "qci-pattern", weak=int(bits) < 2048,
            notes="OpenSSL request key size default. Explicit key generation arguments can override it.",
        )

    if suffix == ".go":
        groups = _go_curve_preferences(text)
    elif suffix in {".cnf", ".conf"}:
        groups = (
            (line_no, token.strip().upper())
            for line_no, line in enumerate(lines, 1)
            if (directive := _OPENSSL_GROUPS.match(line.partition("#")[0]))
            for token in directive[1].strip().strip('"').split(":")
        )
    else:
        groups = ()
    for line_no, name in dict.fromkeys(groups):
        name = _OPENSSL_ALIASES.get(name, name)
        if name in _TLS_GROUPS:
            family, role, status = _TLS_GROUPS[name]
            yield finding(line_no, family, family.removeprefix("ECC-"), role, status, "qci-pattern")

    if path.name not in {"sshd_config", "ssh_config"} and not (
        path.suffix.lower() == ".conf"
        and {"sshd_config.d", "ssh_config.d"}.intersection((root.name, *rel.parts[:-1]))
    ):
        return
    for line_no, line in enumerate(lines, 1):
        directive = _SSH_CIPHERS.match(line.partition("#")[0])
        if not directive:
            continue
        value = directive[1].strip().strip('"').strip()
        if value.startswith("-"):
            continue
        for token in dict.fromkeys(value.lstrip("+^").lower().split(",")):
            if cipher := _SSH_AES_CBC.fullmatch(token.strip()):
                yield finding(line_no, "AES", f"{cipher[1]}-CBC", "cipher", QuantumStatus.WEAK, "qci-ssh-config")
