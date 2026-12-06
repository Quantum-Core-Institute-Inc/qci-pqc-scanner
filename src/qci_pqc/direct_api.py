"""Recognize selected language-specific crypto API calls."""

import re
from collections.abc import Iterator
from pathlib import Path

from . import minified, params
from .models import Finding, QuantumStatus
from .source_text import blank_non_code, go_import_aliases

_NODE_MD5 = re.compile(r"""(?<![\w$.])crypto\s*\.\s*createHash\s*\(\s*(['"])md5\1""", re.I)
_CRYPTO_NAMESPACE = r"System\s*\.\s*Security\s*\.\s*Cryptography"
_DOTNET_USING = re.compile(rf"\busing\s+{_CRYPTO_NAMESPACE}\s*;")
_DOTNET_CALL = re.compile(
    rf"(?<![\w.])(?:(?P<hash_ns>{_CRYPTO_NAMESPACE})\s*\.\s*)?"
    r"(?P<hash>MD5|SHA256)\s*\.\s*HashData\s*\("
    rf"|\bnew\s+(?:global::)?(?:(?P<mac_ns>{_CRYPTO_NAMESPACE})\s*\.\s*)?"
    r"(?P<mac>HMACSHA256)\s*\("
)
_DOTNET_SHADOW = re.compile(
    r"\b(?:class|struct|record)\s+(MD5|SHA256|HMACSHA256)\b"
    r"|\busing\s+(MD5|SHA256|HMACSHA256)\s*="
)
_C_ARGUMENT = r'(?:"(?:\\.|[^"\\])*"|[^,()"]+)'
_OPENSSL_ED25519 = re.compile(
    rf'\bEVP_PKEY_Q_keygen\s*\(\s*{_C_ARGUMENT},\s*{_C_ARGUMENT},\s*"(?i:ed25519)"\s*\)'
)
_C_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"}


def _node_hits(text: str) -> Iterator[int]:
    if "createHash" not in text:
        return
    lines, source_lines = minified.expand(blank_non_code(text, comments_only=True))
    for line, source_line in zip(lines, source_lines):
        code = blank_non_code(line)
        if any(code[match.start()] != " " for match in _NODE_MD5.finditer(line)):
            yield source_line


def inspect_calls(path: Path, root: Path, text: str, lines: list[str]) -> Iterator[Finding]:
    def finding(line_no: int, family: str, param: str, role: str, status: QuantumStatus) -> Finding:
        return Finding(
            id="DIRECT",
            evidence_path=str(path.relative_to(root)),
            evidence_line=line_no,
            evidence_snippet=lines[line_no - 1].strip()[:200],
            family=family,
            parameter_set=param,
            role=role,
            quantum_status=status,
            classical_weak=status == QuantumStatus.WEAK,
            source_scanner="qci-pattern",
            confidence=0.9,
        )

    suffix = path.suffix.lower()
    if suffix in minified.JS_SUFFIXES:
        for line_no in _node_hits(text):
            yield finding(line_no, "MD5", "MD5", "hash", QuantumStatus.WEAK)
    elif suffix == ".go" and "crypto/des" in text:
        code = blank_non_code(text)
        for alias in sorted(go_import_aliases(text, code, "crypto/des")):
            constructor = re.compile(rf"(?<![\w.]){re.escape(alias)}\s*\.\s*(NewCipher|NewTripleDESCipher)\b")
            for match in constructor.finditer(code):
                line_no = code.count("\n", 0, match.start()) + 1
                family = "DES" if match[1] == "NewCipher" else "3DES"
                parameter = params.refine(family, family, lines, line_no - 1)
                yield finding(line_no, family, parameter, "cipher", QuantumStatus.WEAK)
    elif suffix == ".cs":
        code = blank_non_code(text)
        imported = _DOTNET_USING.search(code)
        shadowed = {match[1] or match[2] for match in _DOTNET_SHADOW.finditer(code)}
        for match in _DOTNET_CALL.finditer(code):
            algorithm = match["hash"] or match["mac"]
            if not (match["hash_ns"] or match["mac_ns"]) and (not imported or algorithm in shadowed):
                continue
            line_no = code.count("\n", 0, match.start()) + 1
            if algorithm == "MD5":
                yield finding(line_no, "MD5", "MD5", "hash", QuantumStatus.WEAK)
            elif algorithm == "SHA256":
                yield finding(line_no, "SHA-256", "SHA-256", "hash", QuantumStatus.SAFE_SYMMETRIC)
            else:
                yield finding(line_no, "HMAC", "SHA-256", "mac", QuantumStatus.SAFE_SYMMETRIC)
    elif suffix in _C_SUFFIXES and "EVP_PKEY_Q_keygen" in text:
        code = blank_non_code(text)
        source = blank_non_code(text, comments_only=True)
        for match in _OPENSSL_ED25519.finditer(source):
            if code[match.start()] != " ":
                line_no = source.count("\n", 0, match.start()) + 1
                yield finding(line_no, "Ed25519", "", "keygen", QuantumStatus.VULNERABLE)
