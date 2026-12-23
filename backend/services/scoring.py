"""Pure scoring functions for security / quality / license compliance.

Extracted from server.py during Phase 1.5. Pure (no I/O, no globals)
so they are trivially testable and callable from any service.

Score conventions (0–100, higher = better):
  - 100 = no findings.
  - Each severity tier subtracts a weighted amount.
  - Volume penalties kick in once findings cross specific thresholds.

These numbers feed the dashboard headline gauge: a change here shifts every
repository's score.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping


def calculate_security_score(critical: int, high: int, medium: int, low: int) -> int:
    """Overall security score (0–100)."""
    total_vulns = critical + high + medium + low
    if total_vulns == 0:
        return 100

    total_impact = (critical * 15) + (high * 8) + (medium * 3) + (low * 1)
    score = max(0, 100 - total_impact)

    if total_vulns > 20:
        score = max(0, score - 5)
    if total_vulns > 50:
        score = max(0, score - 10)
    if total_vulns > 100:
        score = max(0, score - 15)

    return score


def security_score_for(findings: Iterable[Mapping]) -> int:
    """Security score from the findings themselves instead of bare counts.

    Upgrading a package fixes all its vulnerabilities, so a package counts once,
    at its worst severity. A finding the scanners are unsure of weighs less.
    """
    weights = {"critical": 15.0, "high": 8.0, "medium": 3.0, "low": 1.0}
    problems: dict[str, float] = {}
    for number, finding in enumerate(findings):
        severity = str(finding.get("severity") or "medium").lower()
        confidence = finding.get("confidence_score")
        factor = min(1.0, max(0.5, float(confidence))) if isinstance(confidence, int | float) else 1.0
        if finding.get("kev") or finding.get("reachable") or finding.get("verified"):
            factor = 1.0  # proven, whatever the scanner's general reliability
        impact = weights.get(severity, 0.0 if severity == "info" else 3.0) * factor
        package = finding.get("package")
        key = f"package:{package}@{finding.get('installed_version')}" if package else f"finding:{number}"
        problems[key] = max(problems.get(key, 0.0), impact)
    return round(max(0.0, 100 - sum(problems.values())))


def calculate_quality_score(quality_issues: Iterable[Mapping]) -> int:
    """Code quality score (0-100).

    One habit, such as not pinning versions in twenty Dockerfiles, is one thing
    to fix. Every doubling of the same rule adds another step instead of every hit.
    """
    weights = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5}
    hits: dict[tuple[str, str], list[str]] = {}
    for number, issue in enumerate(quality_issues):
        # Without a rule id there is nothing to group by.
        rule = str(issue.get("rule_id") or issue.get("rule_code") or f"#{number}")
        severity = str(issue.get("severity", "low")).lower()
        hits.setdefault((str(issue.get("detected_by")), rule), []).append(severity)
    impact = sum(
        max(weights.get(s, 0.0) for s in found) * (1 + math.log2(len(found))) for found in hits.values()
    )
    return int(max(0, 100 - impact))


def calculate_compliance_score(compliance_issues: Iterable[Mapping]) -> int | None:
    """License compliance score (0-100), or None if no license could be read.

    A license nobody could read is no evidence of a problem, so it isn't graded.
    """
    issues = list(compliance_issues)
    # The summary finding says how many of the packages it stands for.
    if issues and all(i.get("packages") and i.get("unreadable") == i["packages"] for i in issues):
        return None
    impact = sum({"high": 15, "medium": 5}.get(str(i.get("license_risk")), 0) for i in issues)
    return max(0, 100 - impact)
