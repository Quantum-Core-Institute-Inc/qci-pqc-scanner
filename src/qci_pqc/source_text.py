"""Offset-preserving masking for C-style source comments and strings."""

import re

# Keep offsets and line numbers when blanking comments and string literals.
_NON_CODE = re.compile(
    r"""(?P<comment>//[^\n]*|/\*.*?(?:\*/|\Z))"""
    r"""|@(?:"(?:[^"]|"")*")|"{3}.*?"{3}"""
    r"""|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`""",
    re.S,
)
_BLANK = re.compile(r"[^\n]")


def blank_non_code(text: str, *, comments_only: bool = False) -> str:
    return _NON_CODE.sub(
        lambda match: match[0] if comments_only and not match["comment"] else _BLANK.sub(" ", match[0]),
        text,
    )


_GO_IMPORT = re.compile(r"(?m)^[ \t]*(?P<keyword>import)\s*(?:\((?P<block>[^)]*)\)|(?P<single>[^\n;]+))")


def go_import_aliases(text: str, code: str, package: str) -> set[str]:
    """Local package names bound by explicit imports in Go source."""
    source = blank_non_code(text, comments_only=True)
    package_spec = re.compile(
        rf"""(?m)^[ \t]*(?:([A-Za-z_]\w*)[ \t]+)?(["`]){re.escape(package)}\2[ \t]*;?[ \t]*$"""
    )
    default_name = package.rsplit("/", 1)[-1]
    aliases = {
        match[1] or default_name
        for declaration in _GO_IMPORT.finditer(source)
        if code[declaration.start("keyword")] != " "
        for match in package_spec.finditer(declaration["single"] or declaration["block"] or "")
    }
    return aliases - {"_"}
