"""Findings in test code: worth a look, but nobody can attack a test."""

from __future__ import annotations

from typing import Any

from .advisories import is_dependency
from .placeholder_secrets import is_secret_finding, is_test_file

_REAL_SECRET = ("critical", "high")  # graded by secret_tier; a real key is real wherever it is


def named_to_look_like_tests(created: set[str], renamed: dict[str, str]) -> frozenset[str]:
    """Files whose name a pull request chose, so the name says nothing about where the code runs.

    Kept as test code: a file moved from one test path to another, and Go's
    ``_test.go``, which the compiler never builds into a program.
    """
    return frozenset(
        path for path in created if not path.endswith("_test.go") and not is_test_file(renamed.get(path, ""))
    )


def mark_test_code(findings: list[dict[str, Any]], unproven: frozenset[str] = frozenset()) -> int:
    """Set ``in_test_code`` in place; returns how many were marked.

    ``unproven``: paths that must not count as test code, see above.
    """
    marked = 0
    for finding in findings:
        path = str(finding.get("file_path") or "")
        if is_dependency(finding) or finding.get("url") or path in unproven or not is_test_file(path):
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
