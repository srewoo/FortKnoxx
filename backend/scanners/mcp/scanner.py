"""Orchestrates the MCP static checks (task 4.2 / F13 layers 1, 2, 4)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from .classifier import Orchestrator, classify_tools
from .config_checks import check_collisions, check_permissions, check_secrets, check_supply_chain
from .discovery import discover_servers
from .findings import make_finding
from .lockfile import check_drift
from .poisoning import analyze_description, top_severity
from .source_tools import ToolDef, discover_tools
from .tool_controls import scan_tool_controls
from .toxic_flow import check_toxic_flows


def poisoning_findings(tools: list[ToolDef]) -> tuple[list[dict[str, Any]], set[tuple[str, int]]]:
    out: list[dict[str, Any]] = []
    flagged: set[tuple[str, int]] = set()
    for t in tools:
        hits = analyze_description(t.description)
        if not hits:
            continue
        flagged.add((t.file, t.line))
        labels = ", ".join(sorted({h.label for h in hits}))
        out.append(make_finding(
            "FKX-MCP-001", f"MCP tool-description poisoning in tool '{t.name}': {labels}", top_severity(hits),
            "mcp-tool-poisoning",
            f"Tool '{t.name}' in {t.file} has a description that tries to steer the agent "
            f"({'; '.join(h.detail for h in hits)}). Descriptions are model-visible instructions; "
            "remove hidden directives.", t.file, t.line,
        ))
    return out, flagged


def scan_mcp_static_with_tools(repo_path: str | Path) -> tuple[list[dict[str, Any]], list[ToolDef], set[tuple[str, int]]]:
    root = Path(repo_path)
    if not root.is_dir():
        return [], [], set()
    servers, tools = discover_servers(root), discover_tools(root)
    findings, flagged = poisoning_findings(tools)
    for s in servers:
        findings += check_permissions(s) + check_supply_chain(s) + check_secrets(s)
    findings += check_collisions(servers, tools)
    findings += check_toxic_flows(servers, tools)
    findings += check_drift(root, servers, tools)
    findings += scan_tool_controls(root)
    return findings, tools, flagged


def scan_mcp_static(repo_path: str | Path) -> list[dict[str, Any]]:
    """Deterministic checks only; no LLM, no network."""
    return scan_mcp_static_with_tools(repo_path)[0]


async def scan_mcp(
    repo_path: str | Path,
    orchestrator: Orchestrator | None = None,
    provider: str = "anthropic",
    model: str | None = None,
) -> list[dict[str, Any]]:
    findings, tools, flagged = await asyncio.to_thread(scan_mcp_static_with_tools, repo_path)
    if orchestrator is not None:
        findings += await classify_tools(orchestrator, tools, flagged, provider, model)
    return findings
