"""Where a line sits in its code, in terms that survive lines being added elsewhere.

Read from indentation, so it works for any language laid out the usual way.
Blank and comment lines are left out: editing them changes no flaw.
"""

from __future__ import annotations

import re
from bisect import bisect_left, insort
from dataclasses import dataclass

_COMMENT = ("#", "//", "/*", "*", "--", "<!--")
_WORD = re.compile(r"\w")
_CLOSERS = (")", "]", "}")
# Adding an import changes no flaw, and is the edit most often made at the top of a file.
_IMPORT = re.compile(r"(import |from \S+ import |#include |using |package |require )")
# Code on each side of a top-level line; the whole file would change with any edit.
_WINDOW = 6


@dataclass(frozen=True)
class Place:
    headers: str  # the lines that open the blocks around it, innermost first
    block: str  # the innermost block; the nearby lines at top level
    offset: int  # position of the line inside that block


def _code(lines: list[str]) -> list[tuple[int, int, str]]:
    """``(line number from 0, indent, text)`` of every line that is code."""
    found = []
    for number, line in enumerate(lines):
        text = " ".join(line.split())
        if text and not text.startswith(_COMMENT):
            found.append((number, len(line) - len(line.lstrip()), text))
    return found


def _headers(code: list[tuple[int, int, str]], at: int) -> list[int]:
    indent, found, unopened = code[at][1], [], False
    for index in range(at - 1, -1, -1):
        _, depth, text = code[index]
        if not _WORD.search(text):
            continue
        closes = text.startswith(_CLOSERS)
        # ``) -> None:`` only ends a header; the name is on the line that opened the bracket.
        if depth < indent or (unopened and depth == indent and not closes):
            found.append(index)
            indent, unopened = depth, closes
        if indent == 0 and not unopened:
            break
    return found


def _end(code: list[tuple[int, int, str]], start: int) -> int:
    for index in range(start + 1, len(code)):
        if code[index][1] <= code[start][1] and _WORD.search(code[index][2]):
            return index
    return len(code)


class Source:
    """One file, read into code lines once however many of its findings are placed."""

    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        code = _code(lines)
        self._imports = {c[0]: c for c in code if _IMPORT.match(c[2])}
        self._body = [c for c in code if c[0] not in self._imports]

    def place_of(self, line: int) -> Place | None:
        """``line`` counts from 1. None if there is no code at or above it."""
        code = self._body
        if flagged := self._imports.get(line - 1):
            code = list(code)
            insort(code, flagged)
        at = bisect_left(code, (line,)) - 1
        if at < 0:
            return None
        headers = _headers(code, at)
        if headers:
            start, end = headers[0], _end(code, headers[0])
        else:
            start, end = max(0, at - _WINDOW), at + _WINDOW + 1
        return Place(
            headers="\n".join(code[i][2] for i in headers),
            block="\n".join(text for _, _, text in code[start:end]),
            offset=at - start,
        )
