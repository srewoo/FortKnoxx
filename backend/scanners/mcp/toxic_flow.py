"""Source / sink / private-data classification and toxic-flow detection (FKX-MCP-008).

A host config is *high* when one server provides untrusted input (source) and a
different server can act on it (sink); *critical* when private data is also
reachable (an exfiltration path). Roles live in ``data.SERVER_ROLE_TABLE`` and
``data.TOOL_ROLE_TABLE``. A single server that is both source and sink is not
flagged on its own (too noisy); the composition across servers is the signal.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from .data import SERVER_ROLE_TABLE, TOOL_ROLE_TABLE
from .discovery import McpServer
from .findings import make_finding
from .source_tools import ToolDef


def server_roles(s: McpServer) -> set[str]:
    hay = " ".join([s.name, s.command, *s.args, s.url]).lower()
    roles: set[str] = set()
    for rx, rset, _label in SERVER_ROLE_TABLE:
        if re.search(rx, hay):
            roles |= rset
    return roles


def tool_roles(name: str) -> set[str]:
    roles: set[str] = set()
    for rx, rset in TOOL_ROLE_TABLE:
        if re.fullmatch(rx, name.lower()):
            roles |= rset
    return roles


def _verdict(members: dict[str, set[str]]) -> tuple[str, str] | None:
    sources = {n for n, r in members.items() if "source" in r}
    sinks = {n for n, r in members.items() if "sink" in r}
    private = {n for n, r in members.items() if "private" in r}
    if not any(a != b for a in sources for b in sinks):
        return None
    desc = f"untrusted-input: {sorted(sources)}; sink: {sorted(sinks)}"
    if private:
        return "critical", f"{desc}; private-data: {sorted(private)} (exfiltration path)"
    return "high", desc


def _flow(where: str, scope: str, file: str, line: int, members: dict[str, set[str]]) -> dict[str, Any] | None:
    verdict = _verdict(members)
    if not verdict:
        return None
    sev, desc = verdict
    kind = "exfiltration path" if sev == "critical" else "source-to-sink flow"
    return make_finding(
        "FKX-MCP-008", f"MCP toxic flow ({kind}) in {where}", sev, "mcp-toxic-flow",
        f"{scope} {where} combines {desc}. Content from the source can steer the sink: an injected "
        "instruction can trigger actions or data leaks without any single server being vulnerable.",
        file, line,
    )


def check_toxic_flows(servers: list[McpServer], tools: list[ToolDef]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    by_host: dict[str, list[McpServer]] = defaultdict(list)
    for s in servers:
        by_host[s.file].append(s)
    for file, group in by_host.items():
        members = {s.name: server_roles(s) for s in group}
        f = _flow(file, "Host config", file, group[0].line, members)
        if f:
            out.append(f)
    by_file: dict[str, list[ToolDef]] = defaultdict(list)
    for t in tools:
        by_file[t.file].append(t)
    for file, group in by_file.items():
        if len(group) < 2:
            continue
        members = {t.name: tool_roles(t.name) for t in group}
        f = _flow(file, "MCP server source", file, group[0].line, members)
        if f:
            out.append(f)
    return out
