"""Findings in test code: worth a look, but nobody can attack a test."""

from __future__ import annotations

from typing import Any

from .advisories import is_dependency
from .placeholder_secrets import is_secret_finding, is_test_file

_REAL_SECRET = ("critical", "high")  # graded by secret_tier; a real key is real wherever it is


def mark_test_code(findings: list[dict[str, Any]]) -> int:
    """Set ``in_test_code`` in place; returns how many were marked."""
    marked = 0
    for finding in findings:
        path = str(finding.get("file_path") or "")
        if is_dependency(finding) or finding.get("url") or not is_test_file(path):
            continue
        if (
            is_secret_finding(finding)
            and finding.get("severity") in _REAL_SECRET
            and not finding.get("review_hint")
        ):
            continue
        finding["in_test_code"] = True
        marked += 1
    return marked
