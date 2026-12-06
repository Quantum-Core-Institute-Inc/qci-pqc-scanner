"""Resolve a single local import to a straight-line Python AES-GCM wrapper."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from functools import cache
from pathlib import Path

from .models import Finding, PythonWrapperEvidence, QuantumStatus
from .python_links import PACKAGE, PRIMITIVES, _bindings, _dotted, python_calls


def _module_path(path: Path, node: ast.ImportFrom, sources: dict[Path, str]) -> Path | None:
    if node.level > len(path.parent.parts) or node.module is None:
        return None
    module = Path(*node.module.split("."))
    if node.level:
        roots = (path.parents[node.level - 1],)
    else:
        roots = path.parents
    matches = {
        candidate
        for root in roots
        for candidate in (root / module.with_suffix(".py"), root / module / "__init__.py")
        if candidate in sources
    }
    return next(iter(matches)) if len(matches) == 1 else None


def _implementation(node: ast.FunctionDef, uses: dict) -> tuple[ast.Call, str, int] | None:
    body = node.body[1:] if ast.get_docstring(node, clean=False) is not None else node.body
    if node.decorator_list or len(body) != 1 or not isinstance(body[0], ast.Return):
        return None
    operation = body[0].value
    if not isinstance(operation, ast.Call) or not isinstance(operation.func, ast.Attribute):
        return None
    primitive = operation.func.value
    if operation.func.attr not in {"encrypt", "decrypt"} or not isinstance(primitive, ast.Call):
        return None
    if any(isinstance(child, ast.Call) and child is not operation and child is not primitive
           for child in ast.walk(operation)):
        return None
    use = uses.get((primitive.lineno, "AES-GCM"))
    if use and use[1] == f"{PRIMITIVES}.ciphers.aead.AESGCM":
        return operation, use[1], use[2]
    return None


def inspect(sources: dict[Path, str], root: Path) -> Iterator[Finding]:
    @cache
    def parsed(path: Path) -> ast.Module | None:
        try:
            tree = ast.parse(sources[path])
        except (SyntaxError, ValueError, RecursionError):
            return None
        if any(
            isinstance(node, ast.Attribute)
            and (_dotted(node) in {("sys", "path"), ("sys", "modules")}
                 or node.attr in {"__dict__", "__import__"})
            or isinstance(node, ast.Name) and node.id in {"exec", "eval", "__import__"}
            or isinstance(node, ast.ImportFrom) and node.module in {"sys", "importlib"}
            or isinstance(node, ast.Import) and any(
                item.name == "importlib" or (item.name == "sys" and item.asname)
                for item in node.names
            )
            for node in ast.walk(tree)
        ):
            return None
        return tree

    @cache
    def exports(path: Path) -> dict[str, tuple[int, str, str, int]]:
        if PACKAGE not in sources[path] or (tree := parsed(path)) is None or any(
            (root / ancestor / f"{PACKAGE}.py").exists() or (root / ancestor / PACKAGE).exists()
            for ancestor in path.parents
        ):
            return {}
        uses = python_calls(sources[path], tree=tree)
        if not uses:
            return {}
        bindings = _bindings(tree)
        return {
            node.name: (operation.lineno, operation.func.attr, api, import_line)
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and bindings[node.name] == 1
            if (implementation := _implementation(node, uses))
            for operation, api, import_line in (implementation,)
        }

    for path, source in sources.items():
        if "from " not in source or (tree := parsed(path)) is None:
            continue
        bindings = _bindings(tree)
        if bindings["*"]:
            continue
        imports = {}
        for node in tree.body:
            if not isinstance(node, ast.ImportFrom) or (target := _module_path(path, node, sources)) is None:
                continue
            for item in node.names:
                local = item.asname or item.name
                if bindings[local] == 1 and (implementation := exports(target).get(item.name)):
                    imports[local] = (target, item.name, node.lineno, implementation)
        if not imports:
            continue
        lines = source.splitlines()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if (imported := imports.get(node.func.id)) is None:
                continue
            target, function, wrapper_import_line, implementation = imported
            if node.lineno <= wrapper_import_line:
                continue
            implementation_line, role, api, provider_import_line = implementation
            yield Finding(
                id="", evidence_path=path.as_posix(), evidence_line=node.lineno,
                evidence_snippet=lines[node.lineno - 1].strip(),
                family="AES", parameter_set="GCM", role=role,
                quantum_status=QuantumStatus.SAFE_SYMMETRIC, source_scanner="qci-python-wrapper",
                confidence=0.95, notes="Statically traced through a local Python wrapper.",
                python_wrapper=PythonWrapperEvidence(
                    target.as_posix(), implementation_line, function, wrapper_import_line,
                    PACKAGE, api, provider_import_line,
                ),
            )
