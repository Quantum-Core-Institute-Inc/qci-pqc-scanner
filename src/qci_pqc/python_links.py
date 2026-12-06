"""Attribute supported Python crypto calls to dependencies declared by their app."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from pathlib import Path
import re

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


# The call and finding family must agree. An import alongside a finding is not
# sufficient to attribute it to that package.
PACKAGE = "cryptography"
PRIMITIVES = f"{PACKAGE}.hazmat.primitives"
APIS = {
    **{
        f"{PRIMITIVES}.hashes.{name}": family
        for name, family in (
            ("MD5", "MD5"), ("SHA1", "SHA-1"), ("SHA224", "SHA-224"),
            ("SHA256", "SHA-256"), ("SHA384", "SHA-384"), ("SHA512", "SHA-512"),
        )
    },
    **{
        f"{PRIMITIVES}.asymmetric.{module}.generate_private_key": family
        for module, family in (("rsa", "RSA"), ("ec", "ECDSA"), ("dsa", "DSA"))
    },
    **{
        f"{PRIMITIVES}.asymmetric.{family.lower()}.{family}PrivateKey.generate": family
        for family in ("Ed25519", "X25519")
    },
    f"{PRIMITIVES}.ciphers.aead.AESGCM": "AES-GCM",
    f"{PRIMITIVES}.ciphers.aead.ChaCha20Poly1305": "ChaCha20-Poly1305",
    f"{PRIMITIVES}.kdf.pbkdf2.PBKDF2HMAC": "PBKDF2",
    f"{PRIMITIVES}.hmac.HMAC": "HMAC",
}
VERSION = r"[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc|\.post|\.dev)[0-9]+)*(?:\+[a-zA-Z0-9]+(?:[._-][a-zA-Z0-9]+)*)?"
PIN = re.compile(r"==\s*(" + VERSION + r")")
NAME = re.compile(r"([\w.-]+)(?:\[[\w., -]+\])?\s*(.*)")


def _dotted(node: ast.AST) -> tuple[str, ...]:
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return (*prefix, node.attr) if prefix else ()
    return ()


def _bindings(tree: ast.Module) -> Counter[str]:
    bindings: Counter[str] = Counter()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for item in node.names:
                local = item.asname or item.name.split(".")[0]
                bindings[local] += 1
        elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if names := _dotted(node):
                bindings[names[0]] += 1
        elif isinstance(node, ast.arg):
            bindings[node.arg] += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            bindings[node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            bindings[node.rest] += 1

    return bindings


def python_calls(source: str, *, tree: ast.Module | None = None) -> dict[tuple[int, str], tuple[str, str, int]]:
    if PACKAGE not in source:
        return {}
    try:
        tree = tree if tree is not None else ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return {}

    imports = {}
    bindings = _bindings(tree)
    for node in tree.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                local = item.asname or item.name.split(".")[0]
                imports[local] = (item.name if item.asname else local, node.lineno)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for item in node.names:
                imports[item.asname or item.name] = (f"{node.module}.{item.name}", node.lineno)

    if bindings["*"]:
        return {}
    matches = defaultdict(list)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not (parts := _dotted(node.func)):
            continue
        local, *attributes = parts
        if local not in imports or bindings[local] != 1:
            continue
        namespace, import_line = imports[local]
        if node.lineno <= import_line:
            continue
        qualified = ".".join((namespace, *attributes))
        if qualified in APIS:
            matches[(node.lineno, APIS[qualified])].append((PACKAGE, qualified, import_line))
    return {key: uses[0] for key, uses in matches.items() if len(uses) == 1}


def _table(parent: dict, name: str) -> dict:
    value = parent.get(name)
    return value if isinstance(value, dict) else {}


def _toml(root: Path, relative: Path) -> dict:
    path = root / relative
    try:
        if not path.resolve().is_relative_to(root):
            return {}
        with path.open("rb") as stream:
            return tomllib.load(stream)
    except (OSError, RuntimeError, UnicodeError, ValueError):
        return {}


def dependencies(root: Path, app: Path, *, include_constraints: bool = False) -> dict[str, dict]:
    """Read only local app manifests. Never inherit another app's versions."""
    requirements = app / "requirements.txt"
    pyproject = app / "pyproject.toml"
    lockfile = app / "poetry.lock"
    project = _toml(root, pyproject)
    declarations = defaultdict(list)
    try:
        source = root / requirements
        if source.resolve().is_relative_to(root):
            lines = source.read_text(encoding="utf-8").splitlines()
        else:
            lines = []
    except (OSError, RuntimeError, UnicodeError):
        lines = []
    project_requirements = _table(project, "project").get("dependencies")
    sources = (
        (requirements, [line.split("#", 1)[0].strip() for line in lines]),
        (pyproject, project_requirements if isinstance(project_requirements, list) else []),
    )
    for path, values in sources:
        for value in values:
            match = NAME.fullmatch(value) if isinstance(value, str) else None
            if not match:
                continue
            name, constraint = match.groups()
            if name.lower() == PACKAGE and not constraint.startswith("@"):
                pin = PIN.fullmatch(constraint.strip())
                declarations[name.lower()].append((path, pin[1] if pin else None, constraint.strip()))
    poetry = _table(_table(_table(project, "tool"), "poetry"), "dependencies")
    for name, spec in poetry.items():
        if name.lower() == PACKAGE and isinstance(spec, str):
            declarations[name.lower()].append((pyproject, spec if re.fullmatch(VERSION, spec) else None, f"=={spec}" if re.fullmatch(VERSION, spec) else spec))

    # Poetry can lock multiple variants. Keep all recorded versions when
    # testing uniqueness, including variants for other Python environments.
    locked = defaultdict(list)
    packages = _toml(root, lockfile).get("package") if declarations else None
    if isinstance(packages, list):
        for entry in packages:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", "")).lower()
            if name in declarations:
                locked[name].append(entry)

    result = {}
    for name, declared in declarations.items():
        pins = {pin for _, pin, _ in declared if pin}
        entries = locked[name]
        versions = {str(entry.get("version", "")) for entry in entries}
        version, state, source = None, "unknown", None
        if entries and len(versions) == 1 and not any(entry.get("source") for entry in entries):
            candidate = next(iter(versions))
            if re.fullmatch(VERSION, candidate) and (not pins or pins == {candidate}):
                version, state, source = candidate, "resolved", lockfile
        elif not entries and len(pins) == 1 and all(pin for _, pin, _ in declared):
            version, state = next(iter(pins)), "declared"
            source = declared[0][0]

        result[name] = {
            "dependency_manifest": declared[0][0].as_posix(),
            "version": version,
            "version_status": state,
            "version_source": source.as_posix() if source else None,
            **({"_constraints": [spec for _, _, spec in declared],
                "_locked": [entry.get("version", "") if not entry.get("source") else "" for entry in entries]}
               if include_constraints else {}),
        }
    return result
