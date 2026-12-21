"""Small string-aware scanners for the regex-based extractors (no new deps)."""

from __future__ import annotations

import bisect
import re

_TOKENS = re.compile(r"""["'`()\[\]{},]""")


def skip_string(text: str, i: int) -> int:
    """Return the index just past the string literal starting at ``text[i]``."""
    quote = text[i]
    n = len(text)
    if quote == '"' and text.startswith('"""', i):
        j = text.find('"""', i + 3)
        return n if j < 0 else j + 3
    j = i + 1
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == quote:
            return j + 1
        if c == "\n" and quote != "`":
            return j
        j += 1
    return n


def _blank(out: list[str], start: int, end: int) -> None:
    for k in range(start, end):
        if out[k] != "\n":
            out[k] = " "


def mask_comments(
    text: str,
    line_markers: tuple[str, ...] = ("//",),
    block: tuple[str, str] | None = ("/*", "*/"),
) -> str:
    """Blank out comments (keeping offsets and newlines) so regexes skip them."""
    out = list(text)
    n = len(text)
    i = 0
    while i < n:
        c = text[i]
        if c in "\"'`":
            i = skip_string(text, i)
        elif block and text.startswith(block[0], i):
            j = text.find(block[1], i + len(block[0]))
            j = n if j < 0 else j + len(block[1])
            _blank(out, i, j)
            i = j
        elif any(text.startswith(m, i) for m in line_markers):
            j = text.find("\n", i)
            j = n if j < 0 else j
            _blank(out, i, j)
            i = j
        else:
            i += 1
    return "".join(out)


def scan_call_args(text: str, open_idx: int) -> tuple[list[str], int] | None:
    """Split the top-level arguments of the call whose ``(`` is at ``open_idx``.

    Returns ``(args, index_of_closing_paren)`` or ``None`` when unbalanced.
    """
    depth = 0
    start = open_idx + 1
    args: list[str] = []
    i = open_idx
    while True:
        m = _TOKENS.search(text, i)
        if not m:
            return None
        i = m.start()
        c = text[i]
        if c in "\"'`":
            i = skip_string(text, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                args.append(text[start:i].strip())
                return [a for a in args if a], i
        elif c == "," and depth == 1:
            args.append(text[start:i].strip())
            start = i + 1
        i += 1


def split_top_level(text: str, sep: str) -> list[str]:
    """Split on a single-character separator outside brackets and strings."""
    parts: list[str] = []
    depth = 0
    start = 0
    i = 0
    while i < len(text):
        c = text[i]
        if c in "\"'`":
            i = skip_string(text, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == sep and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    parts.append(text[start:].strip())
    return [p for p in parts if p]


def string_value(expr: str) -> str | None:
    """Return the contents of a simple quoted literal, else ``None``."""
    expr = expr.strip()
    if len(expr) >= 2 and expr[0] == expr[-1] and expr[0] in "\"'`":
        return expr[1:-1]
    return None


class LineIndex:
    """Offset to 1-based line number."""

    def __init__(self, text: str) -> None:
        self._starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line(self, offset: int) -> int:
        return bisect.bisect_right(self._starts, offset)
