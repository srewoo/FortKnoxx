"""AI agent skill and MCP configuration scanner (SIE spec §5.1 "MCP security", P3).

Two layers:
  * Cisco AI Defense ``skill-scanner`` (Apache-2.0) when installed — static,
    bytecode and pipeline analyzers over every ``SKILL.md`` skill directory.
    Run without ``--use-llm`` so no repository content leaves the host.
  * FortKnoxx built-in rules (``scanners.skill_spector``) always — they also
    cover ``mcp.json`` server configs, which skill-scanner does not.

Output contract of ``skill-scanner scan-all --format json``::

    {"summary": {...}, "results": [{"skill_name", "skill_path"?, "findings": [
        {"rule_id", "severity", "category", "title", "file_path", "line_number", "analyzer"}]}]}
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from scanners.mcp import scan_mcp
from scanners.skill_spector import scan_repo_skills
from utils import scanner_proc

_TIMEOUT_S = 600
_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info"}


def parse_skill_scanner_results(data: dict[str, Any], repo_path: str) -> list[dict[str, Any]]:
    root = os.path.realpath(repo_path)
    findings: list[dict[str, Any]] = []
    for result in data.get("results") or []:
        skill_dir = result.get("skill_path") or result.get("skill_directory") or ""
        for f in result.get("findings") or []:
            raw = str(f.get("file_path") or "SKILL.md")
            joined = raw if os.path.isabs(raw) else os.path.join(skill_dir or root, raw)
            absolute = os.path.realpath(joined if os.path.isabs(joined) else os.path.join(root, joined))
            rel = os.path.relpath(absolute, root) if absolute.startswith(root) else raw
            line = int(f.get("line_number") or 1)
            findings.append(
                {
                    "title": f"Agent skill: {f.get('title') or f.get('rule_id') or 'risky behaviour'}",
                    "severity": _SEVERITY.get(str(f.get("severity", "")).upper(), "medium"),
                    "category": f"ai-skill-{str(f.get('category') or 'risk').lower().replace(' ', '-')}",
                    "owasp_category": "A08",
                    "cwe": "CWE-94",
                    "description": (
                        f"{result.get('skill_name', 'skill')}: {f.get('description') or f.get('title', '')}"
                    ).strip(),
                    "file_path": rel,
                    "line_start": line,
                    "line_end": line,
                    "rule_id": f.get("rule_id"),
                    "detected_by": f"Cisco skill-scanner ({f.get('analyzer', 'static')})",
                }
            )
    return findings


def _has_skills(repo_path: str) -> bool:
    return any(p for p in Path(repo_path).rglob("SKILL.md") if ".git" not in p.parts)


class AgentSkillScanner:
    def __init__(self) -> None:
        self.cisco_path = shutil.which("skill-scanner")

    async def is_available(self) -> bool:
        return True  # built-in rules always run; Cisco engine is an upgrade

    async def _run_cisco(self, repo_path: str) -> list[dict[str, Any]]:
        with tempfile.TemporaryDirectory(prefix="fk_skills_") as out_dir:
            out = Path(out_dir) / "skills.json"
            cmd = [
                self.cisco_path,
                "scan-all",
                repo_path,
                "--recursive",
                "--lenient",
                "--format",
                "json",
                "--output",
                str(out),
            ]
            proc = await asyncio.to_thread(scanner_proc.run, cmd, capture_output=True, text=True, timeout=_TIMEOUT_S, needs_network=False, checkout=repo_path, writable=[out_dir])
            if not out.is_file():
                raise RuntimeError(f"skill-scanner exited {proc.returncode}: {proc.stderr[-300:]}")
            return parse_skill_scanner_results(json.loads(out.read_text()), repo_path)

    async def scan(self, repo_path: str, orchestrator: Any = None) -> list[dict[str, Any]]:
        """Run all agent/MCP checks. ``orchestrator`` (optional) enables the LLM description classifier."""
        findings = await asyncio.to_thread(scan_repo_skills, repo_path)
        findings += await scan_mcp(repo_path, orchestrator)
        if self.cisco_path and _has_skills(repo_path):
            findings += await self._run_cisco(repo_path)
        seen: set[tuple[str, str, int]] = set()
        unique = []
        for f in findings:
            key = (f["file_path"], f["title"], int(f.get("line_start") or 1))
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique
