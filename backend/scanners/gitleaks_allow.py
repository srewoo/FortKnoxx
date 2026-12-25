"""``gitleaks:allow`` is switched off; this marks what it would have hidden."""

from __future__ import annotations

import os

from scanners.inline_suppression import mark, on_lines


def mark_allowed(findings: list[dict], repo_path: str) -> list[dict]:
    for finding in findings:
        path = os.path.join(repo_path, str(finding.get("File") or ""))  # absolute already: kept
        start = int(finding.get("StartLine") or 0)
        if directive := on_lines(path, start, int(finding.get("EndLine") or start), "gitleaks"):
            mark(finding, directive)
    return findings
