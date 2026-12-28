"""Imports in JavaScript and TypeScript files, read with patterns (no parser is shipped).

A pattern can be wrong in both directions, so the caller treats a missing
import as "not found", never as "not used".
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from .files import Walk, is_test

SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte")
_FROM = re.compile(
    r"""\b(?P<kind>import|export)\s+(?P<type>type\s+)?(?P<clause>[\w$*{}\s,]*?)\s*\bfrom\s*["'](?P<spec>[^"'\n]+)["']"""
)
_BARE = re.compile(r"""\bimport\s*["'](?P<spec>[^"'\n]+)["']""")
_CALL = re.compile(r"""\b(?:require(?:\.resolve)?|import)\s*\(\s*["'`](?P<spec>[^"'`\n$]+)["'`]\s*[,)]""")
_DYNAMIC = re.compile(r"""\b(?:require(?:\.resolve)?|import)\s*\(\s*(?:[A-Za-z_$]|`[^`\n]*\$\{)""")
_QUOTED = re.compile(r"""["'`](@?[a-z0-9][a-z0-9._-]*(?:/[a-z0-9._-]+)?)["'`]""")
_COMMENT_LINE = re.compile(r"^\s*(//|\*|/\*)")


def package_of(specifier: str) -> str | None:
    """``@scope/name/sub`` -> ``@scope/name``; None for a relative path or a built-in."""
    if not specifier or specifier[0] in "./#~" or ":" in specifier:
        return None
    parts = specifier.split("/")
    if specifier.startswith("@"):
        return "/".join(parts[:2]).lower() if len(parts) > 1 and parts[1] else None
    return parts[0].lower()


def _types_only(match: re.Match[str]) -> bool:
    if match["type"]:
        return True
    clause = match["clause"].strip()
    if not (clause.startswith("{") and clause.endswith("}")):
        return False
    names = [n.strip() for n in clause[1:-1].split(",") if n.strip()]
    return bool(names) and all(n.startswith("type ") for n in names)


@dataclass
class JsFile:
    path: str
    test: bool
    lines: list[str]
    imports: dict[str, int] = field(default_factory=dict)  # package -> first line of a run-time import
    type_imports: dict[str, int] = field(default_factory=dict)  # package -> line, types only
    strings: set[str] = field(default_factory=set)
    dynamic: list[int] = field(default_factory=list)

    def text(self, line: int) -> str:
        return self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""


def _read(rel: str, text: str) -> JsFile:
    record = JsFile(path=rel, test=is_test(rel), lines=text.splitlines())
    starts = [0]
    for line in record.lines:
        starts.append(starts[-1] + len(line) + 1)

    def line_of(offset: int) -> int:
        low, high = 0, len(starts) - 1
        while low < high:
            mid = (low + high + 1) // 2
            low, high = (mid, high) if starts[mid] <= offset else (low, mid - 1)
        return low + 1

    def live(offset: int) -> int | None:
        number = line_of(offset)
        return None if _COMMENT_LINE.match(record.lines[number - 1]) else number

    quoted = Counter(m.group(1) for m in _QUOTED.finditer(text))
    for pattern in (_FROM, _BARE, _CALL):
        for match in pattern.finditer(text):
            name, number = package_of(match["spec"]), live(match.start())
            quoted[match["spec"].lower()] -= 1  # the import itself is not a second mention
            if not (name and number):
                continue
            types = pattern is _FROM and _types_only(match)
            (record.type_imports if types else record.imports).setdefault(name, number)
    record.dynamic = [n for m in _DYNAMIC.finditer(text) if (n := live(m.start()))]
    record.strings = {name for name, count in quoted.items() if count > 0}
    return record


def scan_javascript(root: str, walk: Walk) -> list[JsFile]:
    return [_read(rel, text) for rel, text in walk.source(root, SUFFIXES)]
