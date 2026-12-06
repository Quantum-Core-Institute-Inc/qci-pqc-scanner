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
