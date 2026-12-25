"""Fold reports of one flaw into one finding.

Two findings are one only if nothing tells them apart: file, line, weakness,
rule and code. Nearby lines are not the same flaw: merging them hid the second
one, for good once the first was dismissed.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from .advisories import advisory_ids, is_dependency, package_of, worst_severity
from .hidden import record_merge
from .merge import combine_evidence

# Scanner reliability scores (0.0 to 1.0)
SCANNER_RELIABILITY = {
    "gitleaks": 0.98,
    "trufflehog": 0.95,
    "semgrep": 0.95,
    "trivy": 0.92,
    "snyk": 0.92,
    "grype": 0.90,
    "cargo-audit": 0.90,
    "syft": 0.90,
    "checkov": 0.88,
    "pip-audit": 0.88,
    "bandit": 0.85,
    "gosec": 0.85,
    "nuclei": 0.85,
    "shellcheck": 0.85,
    "npm-audit": 0.85,
    "eslint": 0.82,
    "spotbugs": 0.82,
    "horusec": 0.80,
    "pyre": 0.80,
    "hadolint": 0.80,
    "zap": 0.75,
    "sqlfluff": 0.75,
    "pylint": 0.70,
    "radon": 0.70,
    "pydeps": 0.70,
    "flake8": 0.65,
}
_LABELS = ((0.85, "Very High"), (0.75, "High"), (0.5, "Medium"))


def _text(value: Any) -> str:
    if isinstance(value, list):
        value = value[0] if value else ""
    return value.lower().strip() if isinstance(value, str) else ""


def fingerprint(issue: dict[str, Any]) -> str:
    """Equal for findings that may be one and the same."""
    if is_dependency(issue):
        # All of them sit at line 0 of one manifest; the package and advisory tell them apart.
        name, version = package_of(issue)
        ids = ",".join(sorted(advisory_ids(issue))) or issue.get("title")
        return f"dependency:{name}@{version}:{ids}"
    file_path = issue.get("file_path", "unknown")
    if issue.get("dedup_key"):
        return f"{file_path}:{issue['dedup_key']}"
    where = ":".join(str(issue.get(k) or "") for k in ("line_start", "line_end", "column", "url", "method"))
    cwe = _text(issue.get("cwe") or issue.get("owasp_category"))
    rule = f"{_text(issue.get('category'))}:{_text(issue.get('rule_id'))}:{_text(issue.get('param'))}"
    code = re.sub(r"\s+", " ", str(issue.get("code_snippet") or "")).strip()
    return f"{file_path}:{where}:{cwe}:{rule}:{code}"


def _scanners(issue: dict[str, Any]) -> set[str]:
    return set(issue.get("detected_by_scanners") or [issue.get("detected_by") or "unknown"])


def _is_same_report(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """One scanner saying two different things on a line means two findings."""
    if not _scanners(a) & _scanners(b) or is_dependency(a) or a.get("dedup_key"):
        return True
    return all(a.get(key) == b.get(key) for key in ("title", "description"))


def _groups(issues: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    by_print: dict[str, list[list[dict[str, Any]]]] = {}
    ordered: list[list[dict[str, Any]]] = []
    for issue in issues:
        candidates = by_print.setdefault(fingerprint(issue), [])
        group = next((g for g in candidates if all(_is_same_report(issue, m) for m in g)), None)
        if group is None:
            group = []
            candidates.append(group)
            ordered.append(group)
        group.append(issue)
    return ordered


def _severity(group: list[dict[str, Any]]) -> str:
    """The most common severity; with a tie the worst one."""
    counts = Counter(_text(i.get("severity")) or "medium" for i in group)
    most = max(counts.values())
    return worst_severity([{"severity": name} for name, count in counts.items() if count == most])


def _fold(group: list[dict[str, Any]], dropped: list[dict] | None) -> dict[str, Any]:
    base = max(group, key=lambda x: len(x.get("description", "")))
    names = sorted(set().union(*(_scanners(i) for i in group)), key=str.lower)
    reliability = sum(SCANNER_RELIABILITY.get(n.lower(), 0.5) for n in names) / len(names)
    score = min(reliability + min(len(names) * 0.1, 0.3), 1.0)
    severity = _severity(group)
    for issue in group:
        if issue is not base:
            combine_evidence(base, issue)
            record_merge(base, issue, dropped)
    base["confidence_score"] = score
    base["confidence_label"] = next((label for low, label in _LABELS if score >= low), "Low")
    base["detection_count"] = len(names)
    base["detected_by_scanners"] = names
    base["severity"] = severity
    return base


def merge_exact(issues: list[dict[str, Any]], dropped: list[dict] | None = None) -> list[dict[str, Any]]:
    """One finding per flaw, with a confidence score; folded reports go to ``dropped``."""
    return [_fold(group, dropped) for group in _groups(issues)]
