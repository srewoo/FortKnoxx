"""Group ``@Decorator`` / ``@Annotation`` runs by nesting depth (TS, Java, Kotlin)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .textscan import scan_call_args, skip_string

_TOKENS = re.compile(r"""["'`{}()@]""")
_NAME = re.compile(r"@([\w.:]+)")


@dataclass
class Deco:
    name: str
    args: str | None
    pos: int

    def render(self) -> str:
        inner = re.sub(r"\s+", " ", self.args or "").strip()
        return f"@{self.name}({inner})" if self.args is not None else f"@{self.name}"


@dataclass
class Block:
    depth: int
    pos: int
    decos: list[Deco] = field(default_factory=list)

    def find(self, *names: str) -> Deco | None:
        return next((d for d in self.decos if d.name in names), None)


def _read_deco(text: str, at: int) -> tuple[Deco, int] | None:
    m = _NAME.match(text, at)
    if not m:
        return None
    end = m.end()
    probe = end
    while probe < len(text) and text[probe] in " \t":
        probe += 1
    if probe < len(text) and text[probe] == "(":
        scanned = scan_call_args(text, probe)
        if scanned:
            return Deco(m.group(1), text[probe + 1 : scanned[1]], at), scanned[1] + 1
    return Deco(m.group(1), None, at), end


def scan_blocks(text: str) -> list[Block]:
    """Return decorator blocks (consecutive decorators) with their brace depth."""
    blocks: list[Block] = []
    depth = parens = 0
    i = 0
    while True:
        m = _TOKENS.search(text, i)
        if not m:
            return blocks
        i, c = m.start(), m.group()
        if c in "\"'`":
            i = skip_string(text, i)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c == "(":
            parens += 1
        elif c == ")":
            parens -= 1
        elif c == "@" and parens == 0:
            i = _read_block(text, i, depth, blocks)
            continue
        i += 1


def _read_block(text: str, at: int, depth: int, blocks: list[Block]) -> int:
    block = Block(depth, at)
    i = at
    while True:
        read = _read_deco(text, i)
        if not read:
            break
        block.decos.append(read[0])
        i = read[1]
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text) or text[i] != "@":
            break
    blocks.append(block)
    return max(i, at + 1)
