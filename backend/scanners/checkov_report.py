"""Read Checkov's JSON: failed checks, comment-skipped checks and unreadable files."""

from __future__ import annotations

import json
import os

from scanners.inline_suppression import mark
from scanners.problems import scan_problem


def _skipped_by_comment(check: dict) -> dict:
    reason = str((check.get("check_result") or {}).get("suppress_comment") or "").strip()
    return mark(dict(check), f"checkov:skip={check.get('check_id')}: {reason}")


def parse_checkov(stdout: str, repo_path: str = "") -> list[dict]:
    """One framework yields a dict; several (terraform + dockerfile) a list."""
    if not stdout.strip():
        raise RuntimeError("Checkov wrote no report")
    data = json.loads(stdout)
    found: list[dict] = []
    unreadable: set[str] = set()
    errors = 0
    for report in data if isinstance(data, list) else [data]:
        if not isinstance(report, dict):
            continue
        results = report.get("results") or {}
        found.extend(results.get("failed_checks") or [])
        found.extend(_skipped_by_comment(check) for check in results.get("skipped_checks") or [])
        unreadable.update(str(path) for path in results.get("parsing_errors") or [])
        errors = max(errors, (report.get("summary") or {}).get("parsing_errors") or 0)
    if unreadable or errors:
        names = sorted(os.path.relpath(p, repo_path) if repo_path else p for p in unreadable)
        shown = ", ".join(names[:10]) or "names not reported"
        scan_problem(f"Checkov could not parse {len(names) or errors} files: {shown}")
    return found
