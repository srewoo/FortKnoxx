"""Per-server config checks: over-permission, supply chain, secrets, collisions (FKX-MCP-003..007)."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from .data import (
    BROAD_ROOTS,
    EXEC_LAUNCHERS,
    HIGH_RISK_FLAG_RE,
    KNOWN_MCP_PACKAGES,
    PLACEHOLDER_RE,
    RISKY_FLAG_RE,
    SECRET_KEY_RE,
    SECRET_VALUE_RE,
    SERVER_ROLE_TABLE,
)
from .discovery import McpServer
from .findings import make_finding
from .packages import package_of, unpinned_reason
from .source_tools import ToolDef


def server_haystack(s: McpServer) -> str:
    return " ".join([s.name, s.command, *s.args, s.url]).lower()


def server_labels(s: McpServer) -> list[str]:
    hay = server_haystack(s)
    return [label for rx, _roles, label in SERVER_ROLE_TABLE if re.search(rx, hay)]


def _is_broad(arg: str) -> bool:
    a = arg.strip().lower()
    return a in BROAD_ROOTS or bool(re.fullmatch(r"(?:~|\$home|\$\{home\})[\\/]?|[a-z]:[\\/]?", a))


def check_permissions(s: McpServer) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def add(sev: str, why: str) -> None:
        out.append(make_finding(
            "FKX-MCP-003", f"Over-permissioned MCP server '{s.name}': {why}", sev, "mcp-overprivileged",
            f"Server '{s.name}' in {s.file}: {why}. Scope the server to the minimum directory/capability.",
            s.file, s.line,
        ))

    if "filesystem" in server_labels(s):
        roots = [a for a in s.args if not a.startswith("-") and _is_broad(a)]
        if roots:
            add("high", f"filesystem root {roots[0]!r} exposes the whole home/disk")
    if "shell/exec" in server_labels(s) or (s.command.lower() in EXEC_LAUNCHERS and "-c" in s.args):
        add("high", "shell/exec capability")
    for a in s.args:
        if re.match(HIGH_RISK_FLAG_RE, a):
            add("high", f"sandbox/safety disabled via {a}")
        elif re.match(RISKY_FLAG_RE, a):
            add("medium", f"permissive flag {a}")
    return out


def check_supply_chain(s: McpServer) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    reason = unpinned_reason(s.command, s.args)
    if reason:
        sev, why = reason
        out.append(make_finding(
            "FKX-MCP-004", f"Unpinned MCP package in server '{s.name}': {why}", sev, "mcp-supply-chain",
            f"Server '{s.name}' in {s.file} runs `{s.command} {' '.join(s.args)[:120]}`: {why}. "
            "Pin an exact version (or image digest). Known-vulnerable versions are covered by the OSV scanner.",
            s.file, s.line,
        ))
    pkg = package_of(s.command, s.args)
    if pkg and pkg not in KNOWN_MCP_PACKAGES:
        near = nearest_known(pkg)
        if near:
            out.append(make_finding(
                "FKX-MCP-005", f"Possible typosquat '{pkg}' (looks like '{near}') in server '{s.name}'", "high",
                "mcp-typosquat",
                f"Package '{pkg}' used by '{s.name}' in {s.file} is one or two edits from well-known '{near}'.",
                s.file, s.line,
            ))
    return out


def edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def nearest_known(pkg: str) -> str | None:
    limit = 1 if len(pkg) < 16 else 2
    best = min(KNOWN_MCP_PACKAGES, key=lambda k: edit_distance(pkg, k))
    return best if edit_distance(pkg, best) <= limit else None


def _mask(value: str) -> str:
    return f"<masked, {len(value)} chars>"


def check_secrets(s: McpServer) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for block, items in (("env", s.env), ("headers", s.headers)):
        for key, value in items.items():
            if not value.strip() or re.match(PLACEHOLDER_RE, value):
                continue
            by_value = bool(re.search(SECRET_VALUE_RE, value))
            if not (by_value or re.search(SECRET_KEY_RE, key)):
                continue
            out.append(make_finding(
                "FKX-MCP-006", f"Literal secret in MCP {block} of '{s.name}': {key}",
                "critical" if by_value else "high", "mcp-hardcoded-secret",
                f"{s.file}: server '{s.name}' sets {block}.{key} to a literal value {_mask(value)}. "
                "Reference an environment variable (${VAR}) instead and rotate the exposed secret.",
                s.file, s.line,
            ))
    return out


def _norm(name: str) -> str:
    return re.sub(r"[-_\s]", "", name.lower())


def check_collisions(servers: list[McpServer], tools: list[ToolDef]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    by_server: dict[str, list[McpServer]] = defaultdict(list)
    for s in servers:
        by_server[_norm(s.name)].append(s)
    for group in by_server.values():
        files = {s.file for s in group}
        if len(files) > 1 or len(group) > 1:
            first = group[1] if len(group) > 1 else group[0]
            out.append(make_finding(
                "FKX-MCP-007", f"MCP server name collision: '{group[0].name}'", "medium", "mcp-name-collision",
                f"Server name '{group[0].name}' is defined {len(group)} times across {sorted(files)}. "
                "A later definition can shadow an approved one.", first.file, first.line,
            ))
    by_tool: dict[str, list[ToolDef]] = defaultdict(list)
    for t in tools:
        by_tool[_norm(t.name)].append(t)
    for group in by_tool.values():
        if len(group) > 1:
            t = group[1]
            out.append(make_finding(
                "FKX-MCP-007", f"MCP tool name collision: '{group[0].name}'", "medium", "mcp-name-collision",
                f"Tool '{group[0].name}' is defined at {[f'{x.file}:{x.line}' for x in group]}. "
                "Duplicate tool names let one server shadow another's tool.", t.file, t.line,
            ))
    return out
