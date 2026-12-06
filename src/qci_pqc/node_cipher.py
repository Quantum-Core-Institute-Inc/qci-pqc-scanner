"""Resolve static AES selections passed to Node.js cipher constructors."""

import re
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path

from tree_sitter import Language, Node, Parser
from tree_sitter_typescript import language_tsx, language_typescript

from .models import Finding, QuantumStatus

_TS = Language(language_typescript())
_TSX = Language(language_tsx())
_MODULES = {"crypto", "node:crypto"}
_CONSTRUCTORS = {"createCipheriv", "createDecipheriv"}
_AES = re.compile(r"aes-(128|192|256)-(cbc|ccm|cfb|ctr|ecb|gcm|ofb)", re.I)
_FUNCTIONS = {
    "function_declaration", "function_expression", "arrow_function", "method_definition",
    "generator_function", "generator_function_declaration",
}
_SCOPES = _FUNCTIONS | {
    "program", "statement_block", "for_statement", "for_in_statement", "switch_body", "catch_clause",
}


def _text(node: Node | None) -> str:
    return node.text.decode("utf-8") if node is not None else ""


def _children(node: Node | None) -> list[Node]:
    return [child for child in node.named_children if child.type != "comment"] if node is not None else []


def _walk(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(_children(current)))


def _string(node: Node | None) -> str | None:
    if node is not None and node.type == "string" and all(c.type == "string_fragment" for c in _children(node)):
        return _text(node)[1:-1]
    return None


def _pattern_names(node: Node | None) -> Iterator[Node]:
    if node is None:
        return
    if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
        yield node
    elif node.type in {"pair_pattern", "assignment_pattern", "object_assignment_pattern"}:
        yield from _pattern_names(node.child_by_field_name("value") or node.child_by_field_name("left"))
    elif node.type in {"array_pattern", "object_pattern", "rest_pattern"}:
        for child in _children(node):
            yield from _pattern_names(child)


def _parameters(function: Node) -> list[tuple[Node | None, Node | None]]:
    formal = function.child_by_field_name("parameters")
    items = _children(formal)
    if formal is None and (parameter := function.child_by_field_name("parameter")) is not None:
        items = [parameter]
    return [
        (item.child_by_field_name("pattern") or item.child_by_field_name("left") or item,
         item.child_by_field_name("value") or item.child_by_field_name("right"))
        for item in items
    ]


class _Bindings:
    """Lexical bindings for constant values, direct wrappers, and Node crypto imports."""

    def __init__(self, nodes: list[Node]):
        self.names: dict[tuple[Node, str], list[Node]] = defaultdict(list)
        self.constants: dict[Node, Node] = {}
        self.apis: dict[Node, str] = {}
        self.written: set[Node] = set()
        declarations = []
        for node in nodes:
            if node.type == "import_statement":
                self._register_import(node)
            elif node.type == "variable_declarator":
                names = list(_pattern_names(node.child_by_field_name("name")))
                is_var = node.parent.type == "variable_declaration"
                for name in names:
                    self._register(name, node.parent, function_scoped=is_var)
                if node.parent.children[0].type == "const":
                    declarations.append((node, names))
            elif node.type in _FUNCTIONS:
                name = node.child_by_field_name("name")
                if name is not None and name.type == "identifier" and node.type != "method_definition":
                    scope = node.parent if node.type.endswith("declaration") else node
                    self._register(name, scope)
                for pattern, _ in _parameters(node):
                    for name in _pattern_names(pattern):
                        self._register(name, node)
            elif node.type in {"class_declaration", "catch_clause", "for_in_statement"}:
                field = {"class_declaration": "name", "catch_clause": "parameter", "for_in_statement": "left"}[node.type]
                scope = node.parent if node.type == "class_declaration" else node
                for name in _pattern_names(node.child_by_field_name(field)):
                    self._register(name, scope)
        for node, names in declarations:
            value = node.child_by_field_name("value")
            if value is None:
                continue
            if self._is_crypto_require(value):
                self._register_require(node.child_by_field_name("name"))
            elif len(names) == 1 and names[0].type == "identifier" and node.child_by_field_name("name") == names[0]:
                self.constants[names[0]] = value
        self._find_mutations(nodes)

    def _register(self, name: Node, scope: Node, *, function_scoped: bool = False) -> None:
        scopes = _FUNCTIONS | {"program"} if function_scoped else _SCOPES
        while scope.type not in scopes:
            scope = scope.parent
        self.names[scope, _text(name)].append(name)

    def resolve(self, name: Node | None) -> Node | None:
        text = _text(name)
        scope = name.parent if name is not None else None
        while scope is not None:
            if matches := self.names.get((scope, text)):
                return matches[0] if len(matches) == 1 else None
            scope = scope.parent
        return None

    def _register_import(self, statement: Node) -> None:
        crypto = _string(statement.child_by_field_name("source")) in _MODULES
        if any(child.type == "type" for child in statement.children):
            crypto = False
        clause = next((child for child in _children(statement) if child.type == "import_clause"), None)
        for child in _children(clause):
            if child.type in {"identifier", "namespace_import"}:
                name = child if child.type == "identifier" else child.named_children[-1]
                self._register(name, statement)
                if crypto:
                    self.apis[name] = "namespace"
            elif child.type == "named_imports":
                for spec in _children(child):
                    original = spec.child_by_field_name("name")
                    name = spec.child_by_field_name("alias") or original
                    if name is None:
                        continue
                    self._register(name, statement)
                    if crypto and _text(original) in _CONSTRUCTORS and not any(n.type == "type" for n in spec.children):
                        self.apis[name] = _text(original)

    def _is_crypto_require(self, node: Node) -> bool:
        if node.type != "call_expression":
            return False
        callee = node.child_by_field_name("function")
        args = _children(node.child_by_field_name("arguments"))
        return (
            _text(callee) == "require" and self.resolve(callee) is None
            and len(args) == 1 and _string(args[0]) in _MODULES
        )

    def _register_require(self, pattern: Node | None) -> None:
        if pattern is None:
            return
        if pattern.type == "identifier":
            self.apis[pattern] = "namespace"
        elif pattern.type == "object_pattern":
            for member in _children(pattern):
                name = member if member.type == "shorthand_property_identifier_pattern" else member.child_by_field_name("value")
                original = member if name == member else member.child_by_field_name("key")
                if name is not None and _text(original) in _CONSTRUCTORS:
                    self.apis[name] = _text(original)

    def _find_mutations(self, nodes: list[Node]) -> None:
        objects = {name for name, val in self.constants.items() if val.type == "object"}
        for node in nodes:
            if node.type in {"assignment_expression", "augmented_assignment_expression", "update_expression", "for_in_statement"}:
                target = node.child_by_field_name("left") or node.child_by_field_name("argument")
                if target is not None:
                    while target.type == "parenthesized_expression" and len(_children(target)) == 1:
                        target = _children(target)[0]
                    target = target.child_by_field_name("object") or target
                    if target.type == "identifier" and (name := self.resolve(target)) is not None:
                        self.written.add(name)
            elif node.type in {"identifier", "shorthand_property_identifier"}:
                name = self.resolve(node)
                if name not in objects or name == node:
                    continue
                parent = node.parent
                if parent.type not in {"member_expression", "subscript_expression"} or parent.child_by_field_name("object") != node:
                    self.written.add(name)
                    continue
                owner = parent.parent
                while owner is not None and owner.type == "parenthesized_expression":
                    parent, owner = owner, owner.parent
                if owner is not None and (owner.type == "unary_expression" or owner.child_by_field_name("function") == parent):
                    self.written.add(name)

    def cipher(self, callee: Node | None) -> str | None:
        if callee is None:
            return None
        if callee.type == "identifier":
            name = self.resolve(callee)
            api = self.apis.get(name)
            if api in _CONSTRUCTORS and name not in self.written:
                return api
        elif callee.type == "member_expression":
            obj = callee.child_by_field_name("object")
            name = self.resolve(obj) if obj is not None and obj.type == "identifier" else None
            method = _text(callee.child_by_field_name("property"))
            if self.apis.get(name) == "namespace" and method in _CONSTRUCTORS and name not in self.written:
                return method
        return None

    def _constant(self, node: Node) -> Node | None:
        name = self.resolve(node)
        value = self.constants.get(name)
        return value if value is not None and value.end_byte <= node.start_byte and name not in self.written else None

    def argument(self, node: Node) -> str | None:
        if node.type == "identifier":
            value = self._constant(node)
            return _string(value)
        if node.type in {"member_expression", "subscript_expression"}:
            obj = node.child_by_field_name("object")
            prop = node.child_by_field_name("property")
            key = _text(prop) if prop is not None else _string(node.child_by_field_name("index"))
            value = self._constant(obj) if obj is not None and obj.type == "identifier" else None
            fields = _children(value)
            if value is None or value.type != "object":
                return None
            matches = []
            for field in fields:
                field_key = field.child_by_field_name("key")
                if field.type != "pair" or field_key is None or field_key.type not in {"property_identifier", "string"}:
                    return None
                if (_string(field_key) if field_key.type == "string" else _text(field_key)) == key:
                    matches.append(field.child_by_field_name("value"))
            return _string(matches[0]) if len(matches) == 1 else None
        if node.type == "template_string":
            parts = []
            for child in _children(node):
                if child.type == "string_fragment":
                    parts.append(_text(child))
                    continue
                expressions = _children(child)
                if child.type != "template_substitution" or len(expressions) != 1 or expressions[0].type != "identifier":
                    return None
                value = self._constant(expressions[0])
                literal = _string(value)
                if literal is None and value is not None and value.type == "number" and re.fullmatch(r"[0-9]+", _text(value)):
                    literal = _text(value)
                if literal is None:
                    return None
                parts.append(literal)
            return "".join(parts)
        return _string(node)


def _wrapper(function: Node, bindings: _Bindings) -> tuple[int, Node | None, Node, str] | None:
    body = _children(function.child_by_field_name("body"))
    if not body or body[0].type not in {
        "lexical_declaration", "variable_declaration", "return_statement", "expression_statement",
    }:
        return None
    first = _children(body[0])
    if len(first) != 1:
        return None
    call = first[0]
    if call.type == "variable_declarator":
        call = call.child_by_field_name("value")
    if call is None or call.type != "call_expression":
        return None
    method = bindings.cipher(call.child_by_field_name("function"))
    args = _children(call.child_by_field_name("arguments"))
    if not method or len(args) < 3 or args[0].type != "identifier":
        return None
    parameter = bindings.resolve(args[0])
    if parameter is None or parameter in bindings.written:
        return None
    formal = [(name, default) for name, default in _parameters(function) if _text(name) != "this"]
    for position, (name, default) in enumerate(formal):
        if name is not None and name.type == "identifier" and name == parameter:
            return position, default, call, method
    return None


def inspect_aes(path: Path, root: Path, text: str, lines: list[str]) -> Iterator[Finding]:
    """Inventory literal or statically resolvable Node.js AES cipher selections."""
    suffix = path.suffix.lower()
    if suffix not in {".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}:
        return
    if "crypto" not in text or not any(name in text for name in _CONSTRUCTORS):
        return
    language = _TSX if suffix in {".jsx", ".tsx"} else _TS
    tree = Parser(language).parse(text.encode("utf-8"))
    nodes = list(_walk(tree.root_node))
    bindings = _Bindings(nodes)
    wrappers = {
        node.child_by_field_name("name"): wrapper
        for node in nodes
        if node.type == "function_declaration" and (wrapper := _wrapper(node, bindings))
    }
    for call in nodes:
        if call.type != "call_expression" or call.has_error:
            continue
        args = _children(call.child_by_field_name("arguments"))
        callee = call.child_by_field_name("function")
        method = bindings.cipher(callee)
        site = call
        note = ""
        if method and len(args) >= 3:
            algorithm = bindings.argument(args[0])
        elif callee is not None and callee.type == "identifier":
            name = bindings.resolve(callee)
            if name not in wrappers or name in bindings.written:
                continue
            position, default, constructor, method = wrappers[name]
            if any(arg.type == "spread_element" for arg in args[:position + 1]):
                continue
            if position < len(args):
                algorithm = bindings.argument(args[position])
                note = f"Passed to Node.js {method} at line {constructor.start_point.row + 1}."
            else:
                algorithm = _string(default)
                site = constructor
                note = f"Wrapper default selected by the call at line {call.start_point.row + 1}."
        else:
            continue
        if not algorithm or not (match := _AES.fullmatch(algorithm)):
            continue
        line_no = site.start_point.row + 1
        yield Finding(
            id="NODE-AES",
            evidence_path=str(path.relative_to(root)),
            evidence_line=line_no,
            evidence_snippet=lines[line_no - 1].strip()[:200],
            family="AES",
            parameter_set=f"{match[1]}-{match[2].upper()}",
            role="encrypt" if method == "createCipheriv" else "decrypt",
            quantum_status=QuantumStatus.SAFE_SYMMETRIC,
            source_scanner="qci-node-cipher",
            confidence=0.95,
            notes=note,
        )
