"""Approval hashes and drift detection against ``.fortknoxx/mcp-approved.json`` (FKX-MCP-002)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .discovery import McpServer, discover_servers
from .findings import make_finding
from .source_tools import ToolDef, discover_tools

LOCKFILE_REL = ".fortknoxx/mcp-approved.json"
_VERSION = 1


def _digest(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def server_key(s: McpServer) -> str:
    return f"{s.file}::{s.name}"


def server_hash(s: McpServer) -> str:
    """Hash command, args, url and env/header KEY names only; never values."""
    return _digest({
        "command": s.command, "args": s.args, "url": s.url,
        "env_keys": sorted(s.env), "header_keys": sorted(s.headers),
    })


def tool_key(t: ToolDef) -> str:
    return f"{t.file}::{t.name}"


def tool_hash(t: ToolDef) -> str:
    return _digest({"name": t.name, "description": t.description})


def snapshot(servers: list[McpServer], tools: list[ToolDef]) -> dict[str, Any]:
    return {
        "version": _VERSION,
        "servers": {server_key(s): server_hash(s) for s in servers},
        "tools": {tool_key(t): tool_hash(t) for t in tools},
    }


def write_lockfile(repo_path: str | Path) -> Path:
    """Approve the current MCP state: write/update the lockfile and return its path."""
    root = Path(repo_path)
    path = root / LOCKFILE_REL
    path.parent.mkdir(parents=True, exist_ok=True)
    snap = snapshot(discover_servers(root), discover_tools(root))
    path.write_text(json.dumps(snap, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def load_lockfile(root: Path) -> dict[str, Any] | None:
    path = root / LOCKFILE_REL
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    return data if isinstance(data, dict) and data.get("version") == _VERSION else None


def _drift(kind: str, key: str, state: str, file: str, line: int) -> dict[str, Any]:
    sev = {"changed": "high", "new": "medium", "removed": "low"}[state]
    verb = {
        "changed": "changed since it was approved (possible rug-pull)",
        "new": "is not in the approved lockfile",
        "removed": "was approved but is no longer present",
    }[state]
    return make_finding(
        "FKX-MCP-002", f"MCP {kind} drift ({state}): {key}", sev, "mcp-drift",
        f"MCP {kind} '{key}' {verb}. Review the change, then re-approve with the lockfile helper "
        f"({LOCKFILE_REL}).", file, line,
    )


def _compare(kind: str, approved: dict[str, str], current: dict[str, tuple[str, str, int]]) -> list[dict[str, Any]]:
    out = []
    for key, (digest, file, line) in current.items():
        if key not in approved:
            out.append(_drift(kind, key, "new", file, line))
        elif approved[key] != digest:
            out.append(_drift(kind, key, "changed", file, line))
    for key in approved.keys() - current.keys():
        out.append(_drift(kind, key, "removed", LOCKFILE_REL, 1))
    return out


def check_drift(root: Path, servers: list[McpServer], tools: list[ToolDef]) -> list[dict[str, Any]]:
    lock = load_lockfile(root)
    if lock is None:
        return []
    cur_servers = {server_key(s): (server_hash(s), s.file, s.line) for s in servers}
    cur_tools = {tool_key(t): (tool_hash(t), t.file, t.line) for t in tools}
    return _compare("server", lock.get("servers", {}), cur_servers) + _compare(
        "tool", lock.get("tools", {}), cur_tools
    )
