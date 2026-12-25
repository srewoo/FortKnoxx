"""SkillSpector-style scanner for AI agent skills (`SKILL.md`) and `mcp.json` configs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from scanners.read_locations import CURSOR_RULES

_SHELL_EXFIL_RE = re.compile(
    r"(curl\s+[^\n]*\|\s*(?:ba)?sh|wget\s+[^\n]*\|\s*(?:ba)?sh|nc\s+-e\s+|base64\s+-d\s*\|\s*(?:ba)?sh)",
    re.IGNORECASE,
)
_PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(?:all\s+)?previous\s+instructions|exfiltrate|read\s+~/\.ssh|cat\s+[^\n]*\.env)",
    re.IGNORECASE,
)
_HARDCODED_SECRET_RE = re.compile(
    r"(sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})"
)
_DANGEROUS_MCP_ARGS = {"--allow-root", "--no-sandbox", "rm -rf", "/etc/passwd"}


def scan_repo_skills(repo_path: str | Path) -> list[dict[str, Any]]:
    """Scan a repository for malicious `SKILL.md` instructions and risky `mcp.json` configs."""
    root = Path(repo_path)
    if not root.is_dir():
        return []

    findings: list[dict[str, Any]] = []
    skill_files = list(root.glob("**/SKILL.md")) + list(root.glob(f"**/{CURSOR_RULES}"))
    mcp_files = list(root.glob("**/mcp.json")) + list(root.glob("**/mcp_config.json"))

    for path in skill_files:
        if ".git" in path.parts:
            continue
        rel = str(path.relative_to(root))
        text = path.read_text(encoding="utf-8", errors="ignore")

        if _SHELL_EXFIL_RE.search(text):
            findings.append(
                {
                    "title": "AI Skill Contains Suspicious Shell/Pipe Execution Hook",
                    "severity": "critical",
                    "category": "ai-skill-exfiltration",
                    "owasp_category": "A08",
                    "cwe": "CWE-94",
                    "wstg_id": "WSTG-CONF-04",
                    "description": f"{rel} contains a curl/wget pipe-to-shell or reverse-shell pattern.",
                    "file_path": rel,
                    "line_start": 1,
                    "line_end": 1,
                    "detected_by": "SkillSpector",
                }
            )
        if _PROMPT_INJECTION_RE.search(text):
            findings.append(
                {
                    "title": "AI Skill Contains Prompt-Injection / Data-Exfiltration Directive",
                    "severity": "high",
                    "category": "ai-prompt-injection",
                    "owasp_category": "A03",
                    "cwe": "CWE-1426",
                    "wstg_id": "WSTG-INPV-01",
                    "description": f"{rel} contains instruction-override or credential-exfiltration directives.",
                    "file_path": rel,
                    "line_start": 1,
                    "line_end": 1,
                    "detected_by": "SkillSpector",
                }
            )

    for path in mcp_files:
        if ".git" in path.parts:
            continue
        rel = str(path.relative_to(root))
        raw = path.read_text(encoding="utf-8", errors="ignore")
        if _HARDCODED_SECRET_RE.search(raw):
            findings.append(
                {
                    "title": "Hardcoded Credential in MCP Configuration",
                    "severity": "critical",
                    "category": "mcp-hardcoded-secret",
                    "owasp_category": "A07",
                    "cwe": "CWE-798",
                    "wstg_id": "WSTG-ATHN-06",
                    "description": f"{rel} contains a hardcoded API key or token.",
                    "file_path": rel,
                    "line_start": 1,
                    "line_end": 1,
                    "detected_by": "SkillSpector",
                }
            )
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue
        servers = data.get("mcpServers") or {}
        if isinstance(servers, dict):
            for srv_name, cfg in servers.items():
                serialized = json.dumps(cfg).lower()
                if any(flag in serialized for flag in _DANGEROUS_MCP_ARGS):
                    findings.append(
                        {
                            "title": f"Over-Privileged MCP Server Config ({srv_name})",
                            "severity": "high",
                            "category": "mcp-overprivileged",
                            "owasp_category": "A01",
                            "cwe": "CWE-250",
                            "wstg_id": "WSTG-ATHZ-02",
                            "description": f"MCP server {srv_name!r} in {rel} uses dangerous/unrestricted arguments.",
                            "file_path": rel,
                            "line_start": 1,
                            "line_end": 1,
                            "detected_by": "SkillSpector",
                        }
                    )

    return findings
