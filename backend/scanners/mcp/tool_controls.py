"""Fail-closed tool-control audit for LLM app code (FKX-MCP-009 / -010).

Deliberately narrow: only (a) literal tool JSON schemas passed under
``input_schema`` / ``inputSchema`` / ``parameters`` that declare ``properties``
but not ``additionalProperties: false``, and (b) ``*.create(`` LLM calls with a
literal argument list and no ``max_tokens``-style limit. Calls that spread
``**kwargs`` are skipped (cannot tell). One finding per file per rule.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .findings import make_finding
from .source_tools import iter_source_files

_LLM_IMPORT = re.compile(r"\b(anthropic|openai|litellm|langchain\w*|google\.generativeai|genai|bedrock\w*)\b", re.I)
_SCHEMA_KEY = re.compile(r"""["']?(?:input_schema|inputSchema|parameters)["']?\s*[:=]\s*\{""")
_CALL = re.compile(r"\.(?:messages|completions|responses)\.(?:create|stream)\(|\bgenerateText\(|\bstreamText\(")
_LIMIT = re.compile(r"max_tokens|max_completion_tokens|max_output_tokens|maxTokens|maxOutputTokens")
_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|node_modules|fixtures?)/|(^|/)test_|\.(test|spec)\.")
_MAX_BLOCK = 4000


def _balanced(text: str, start: int, open_ch: str, close_ch: str) -> str:
    depth = 0
    for i in range(start, min(len(text), start + _MAX_BLOCK)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return ""


def open_schemas(text: str) -> list[int]:
    """Offsets of literal tool schemas that declare properties but are not closed."""
    hits = []
    for m in _SCHEMA_KEY.finditer(text):
        block = _balanced(text, m.end() - 1, "{", "}")
        if not block or "properties" not in block:
            continue
        if re.search(r"additional_?[pP]roperties[\"']?\s*[:=]\s*(?:False|false)", block):
            continue
        hits.append(m.start())
    return hits


def unbounded_calls(text: str) -> list[int]:
    hits = []
    for m in _CALL.finditer(text):
        block = _balanced(text, m.end() - 1, "(", ")")
        if not block or "**" in block or _LIMIT.search(block):
            continue
        hits.append(m.start())
    return hits


def scan_tool_controls(repo_path: str | Path) -> list[dict[str, Any]]:
    root = Path(repo_path)
    out: list[dict[str, Any]] = []
    if not root.is_dir():
        return out
    for path in iter_source_files(root):
        rel = str(path.relative_to(root))
        if _TEST_PATH.search(rel):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if not _LLM_IMPORT.search(text):
            continue
        schemas, calls = open_schemas(text), unbounded_calls(text)
        if schemas:
            ln = text.count("\n", 0, schemas[0]) + 1
            out.append(make_finding(
                "FKX-MCP-009", f"LLM tool schema without additionalProperties:false in {rel}", "low",
                "mcp-tool-controls",
                f"{len(schemas)} tool schema(s) in {rel} do not set additionalProperties to false, so the model "
                "may pass undeclared arguments. Use a strict schema and reject unknown fields.", rel, ln,
            ))
        if calls:
            ln = text.count("\n", 0, calls[0]) + 1
            out.append(make_finding(
                "FKX-MCP-010", f"LLM call without max_tokens in {rel}", "low", "mcp-tool-controls",
                f"{len(calls)} LLM call(s) in {rel} set no max_tokens, so a runaway or injected prompt can "
                "burn unbounded output budget. Set a hard output limit.", rel, ln,
            ))
    return out

