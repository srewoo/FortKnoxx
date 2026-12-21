"""Discovery of MCP host configs and the servers they declare (F13 layer 1)."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .data import SKIP_DIRS

_CONFIG_NAMES = frozenset({".mcp.json", "mcp.json", "claude_desktop_config.json"})
_JSONC_LINE = re.compile(r"^\s*//.*$", re.MULTILINE)
_TRAILING_COMMA = re.compile(r",(\s*[}\]])")


@dataclass
class McpServer:
    name: str
    file: str  # repo-relative path of the host config
    command: str = ""
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    url: str = ""
    line: int = 1


def _is_config(path: Path) -> bool:
    if path.name in _CONFIG_NAMES:
        return True
    return path.name == "settings.json" and path.parent.name == ".vscode"


def find_config_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            if _is_config(p):
                found.append(p)
    return sorted(found)


def load_json_lenient(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        cleaned = _TRAILING_COMMA.sub(r"\1", _JSONC_LINE.sub("", text))
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            return None


def _server_maps(data: Any) -> list[dict[str, Any]]:
    """Return every ``{name: config}`` map in a host config (mcpServers / servers / vscode keys)."""
    if not isinstance(data, dict):
        return []
    maps: list[dict[str, Any]] = []
    for key in ("mcpServers", "servers", "mcp.servers"):
        if isinstance(data.get(key), dict):
            maps.append(data[key])
    nested = data.get("mcp")
    if isinstance(nested, dict):
        for key in ("servers", "mcpServers"):
            if isinstance(nested.get(key), dict):
                maps.append(nested[key])
    return maps


def _str_map(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in value.items()}


def _line_of_key(text: str, name: str) -> int:
    m = re.search(rf'"{re.escape(name)}"\s*:', text)
    return text.count("\n", 0, m.start()) + 1 if m else 1


def parse_servers(text: str, rel: str) -> list[McpServer]:
    servers: list[McpServer] = []
    for smap in _server_maps(load_json_lenient(text)):
        for name, cfg in smap.items():
            if not isinstance(cfg, dict):
                continue
            args = cfg.get("args")
            servers.append(
                McpServer(
                    name=str(name),
                    file=rel,
                    command=str(cfg.get("command") or ""),
                    args=[str(a) for a in args] if isinstance(args, list) else [],
                    env=_str_map(cfg.get("env")),
                    headers=_str_map(cfg.get("headers")),
                    url=str(cfg.get("url") or cfg.get("serverUrl") or ""),
                    line=_line_of_key(text, str(name)),
                )
            )
    return servers


def discover_servers(repo_path: str | Path) -> list[McpServer]:
    root = Path(repo_path)
    if not root.is_dir():
        return []
    servers: list[McpServer] = []
    for path in find_config_files(root):
        text = path.read_text(encoding="utf-8", errors="ignore")
        servers.extend(parse_servers(text, str(path.relative_to(root))))
    return servers
