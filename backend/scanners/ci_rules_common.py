"""Shared helpers for the CI-workflow rule modules."""

from __future__ import annotations

import re
from typing import Any

SECRET_NAME = re.compile(r"(?i)\b\w*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY)\w*\b")


def line_of(text: str, needle: str) -> int:
    """1-based line of the first occurrence of ``needle``; 1 if absent."""
    if not needle:
        return 1
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


def finding(
    rule_id: str, severity: str, path: str, line: int, title: str, description: str, cwe: str
) -> dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "category": "ci-workflow",
        "owasp_category": "A08:2021 - Software and Data Integrity Failures",
        "cwe": cwe,
        "description": description,
        "file_path": path,
        "line_start": line,
        "line_end": line,
        "rule_id": rule_id,
        "detected_by": "ci_workflow_scanner",
    }
