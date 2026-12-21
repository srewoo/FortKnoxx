"""Extract MCP tool definitions (name, description) from server source code."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from .data import SKIP_DIRS, SOURCE_EXTS

_STR = (
    r"""(?s:\"\"\".*?\"\"\"|'''.*?'''|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`)"""
)
_MCP_MARKER = re.compile(r"modelcontextprotocol|FastMCP|mcp\.server|from mcp|import mcp|@mcp/|McpServer", re.I)
_NAME_FIRST = re.compile(rf"\.(?:tool|registerTool|register_tool|add_tool)\(\s*({_STR})\s*(?:,\s*({_STR}))?")
_PY_DECORATOR = re.compile(
    rf"@\w+\.tool\(([^)]*)\)\s*\n\s*(?:async\s+)?def\s+(\w+)\([^)]*\)[^:\n]*:\s*\n\s*({_STR})?"
)
_TOOL_CTOR = re.compile(r"\bTool\(")
_OBJ_LITERAL = re.compile(rf"name\s*:\s*({_STR})\s*,\s*description\s*:\s*({_STR})")
_DESC_KW = re.compile(rf"description\s*[=:]\s*({_STR})")
_NAME_KW = re.compile(rf"\bname\s*[=:]\s*({_STR})")
_WINDOW = 1500


@dataclass(frozen=True)
class ToolDef:
    name: str
    description: str
    file: str
    line: int


def _unquote(lit: str) -> str:
    for q in ('"""', "'''"):
        if lit.startswith(q) and lit.endswith(q) and len(lit) >= 6:
            return lit[3:-3].strip()
    return lit[1:-1] if len(lit) >= 2 else lit


def _call_end(text: str, open_idx: int) -> int:
    """End offset of the call whose ``(`` is at ``open_idx`` (naive depth count, bounded)."""
    depth = 0
    for i in range(open_idx, min(len(text), open_idx + _WINDOW)):
        depth += (text[i] == "(") - (text[i] == ")")
        if depth == 0:
            return i
    return min(len(text), open_idx + _WINDOW)


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def extract_tools(text: str, rel: str) -> list[ToolDef]:
    if not _MCP_MARKER.search(text):
        return []
    found: dict[tuple[str, int], ToolDef] = {}

    def add(name: str, desc: str, pos: int) -> None:
        ln = _line(text, pos)
        found.setdefault((name, ln), ToolDef(name, desc, rel, ln))

    for m in _NAME_FIRST.finditer(text):
        desc = _unquote(m.group(2)) if m.group(2) else ""
        if not desc:
            d = _DESC_KW.search(text, m.end(), _call_end(text, text.rfind("(", 0, m.start(1) + 1)))
            desc = _unquote(d.group(1)) if d else ""
        add(_unquote(m.group(1)), desc, m.start())
    for m in _PY_DECORATOR.finditer(text):
        args = m.group(1)
        nm, dm = _NAME_KW.search(args), _DESC_KW.search(args)
        desc = _unquote(dm.group(1)) if dm else (_unquote(m.group(3)) if m.group(3) else "")
        add(_unquote(nm.group(1)) if nm else m.group(2), desc, m.start())
    for m in _TOOL_CTOR.finditer(text):
        window_end = _call_end(text, m.end() - 1)
        nm, dm = _NAME_KW.search(text, m.end(), window_end), _DESC_KW.search(text, m.end(), window_end)
        if nm and dm:
            add(_unquote(nm.group(1)), _unquote(dm.group(1)), m.start())
    for m in _OBJ_LITERAL.finditer(text):
        add(_unquote(m.group(1)), _unquote(m.group(2)), m.start())
    return list(found.values())


def iter_source_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix in SOURCE_EXTS and p.stat().st_size <= 1_000_000:
                yield p


def discover_tools(repo_path: str | Path) -> list[ToolDef]:
    root = Path(repo_path)
    tools: list[ToolDef] = []
    if not root.is_dir():
        return tools
    for path in iter_source_files(root):
        text = path.read_text(encoding="utf-8", errors="ignore")
        tools.extend(extract_tools(text, str(path.relative_to(root))))
    return tools
