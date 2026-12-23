"""What a person's decision changes at once: the finding's tier and the scan's numbers."""

from __future__ import annotations

from collections import Counter
from typing import Any

from engines.triage.evidence_gate import CONFIRMED_QUERY, NEEDS_REVIEW, review_reason
from services.finding_triage import TriageStatus as T
from services.scoring import security_score_for

_MAX_FINDINGS = 10_000
_SCORED = dict.fromkeys(
    ("severity", "confidence_score", "kev", "reachable", "verified", "package", "installed_version"), 1
)


def tier_for(finding: dict[str, Any], status: T) -> dict[str, Any]:
    """``$set`` fields that move the finding in or out of "needs review"; empty if it stays."""
    if status == T.FALSE_POSITIVE:
        reason = review_reason({**finding, "triage_status": status.value})
        return {"triage_tier": NEEDS_REVIEW, "review_reason": reason}
    if status in (T.CONFIRMED, T.REMEDIATION, T.OPEN):
        return {"triage_tier": None, "review_reason": None}
    return {}


async def recount_scan(db: Any, scan_id: str | None) -> None:
    """Severity counts and security score of a scan, from its findings as they are now."""
    if not scan_id:
        return
    rows = await db.vulnerabilities.find(
        {"scan_id": scan_id, **CONFIRMED_QUERY}, {"_id": 0, **_SCORED}
    ).to_list(_MAX_FINDINGS)
    counts = Counter(str(r.get("severity") or "medium").lower() for r in rows)
    update = {
        "vulnerabilities_count": len(rows),
        "review_count": await db.vulnerabilities.count_documents(
            {"scan_id": scan_id, "triage_tier": NEEDS_REVIEW}
        ),
        "security_score": security_score_for(rows),
        **{f"{level}_count": counts.get(level, 0) for level in ("critical", "high", "medium", "low")},
    }
    await db.scans.update_one({"id": scan_id}, {"$set": update})
