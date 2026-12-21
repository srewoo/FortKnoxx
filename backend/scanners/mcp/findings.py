"""Finding construction shared by all MCP checks."""

from __future__ import annotations

from typing import Any

DETECTED_BY = "FortKnoxx MCP static"

# rule_id -> (default title stem, owasp, cwe)
RULES: dict[str, tuple[str, str, str]] = {
    "FKX-MCP-001": ("MCP tool-description poisoning", "A03", "CWE-1426"),
    "FKX-MCP-002": ("MCP approval-hash drift", "A08", "CWE-494"),
    "FKX-MCP-003": ("Over-permissioned MCP server", "A01", "CWE-250"),
    "FKX-MCP-004": ("Unpinned MCP package", "A08", "CWE-829"),
    "FKX-MCP-005": ("Possible typosquatted MCP package", "A08", "CWE-829"),
    "FKX-MCP-006": ("Literal secret in MCP env block", "A07", "CWE-798"),
    "FKX-MCP-007": ("MCP name collision", "A04", "CWE-694"),
    "FKX-MCP-008": ("MCP toxic flow", "A01", "CWE-653"),
    "FKX-MCP-009": ("LLM tool schema not fail-closed", "A04", "CWE-20"),
    "FKX-MCP-010": ("LLM call without max_tokens", "A04", "CWE-770"),
    "FKX-MCP-011": ("MCP tool description flagged by classifier (needs review)", "A03", "CWE-1426"),
}


def make_finding(
    rule_id: str,
    title: str,
    severity: str,
    category: str,
    description: str,
    file_path: str,
    line: int = 1,
    **extra: Any,
) -> dict[str, Any]:
    _, owasp, cwe = RULES[rule_id]
    finding: dict[str, Any] = {
        "title": title,
        "severity": severity,
        "category": category,
        "owasp_category": owasp,
        "cwe": cwe,
        "description": description,
        "file_path": file_path,
        "line_start": max(1, int(line)),
        "line_end": max(1, int(line)),
        "rule_id": rule_id,
        "detected_by": DETECTED_BY,
    }
    finding.update(extra)
    return finding


def line_of(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1
