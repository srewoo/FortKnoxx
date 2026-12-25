"""What a person's decision changes at once: the finding's tier and the scan's numbers."""

from __future__ import annotations

import logging
import uuid
from collections import Counter
from typing import Any

from fastapi import BackgroundTasks

from engines.triage.evidence_gate import CONFIRMED_QUERY, NEEDS_REVIEW, review_reason
from services.audit_writer import record_audit
from services.finding_store import PULL_REQUEST_FINDINGS
from services.finding_triage import TriageStatus as T
from services.finding_triage import pending_dismissal
from services.live_counts import UNSCORED_SCAN_TYPES
from services.pull_requests.decision import after_decision
from services.scoring import security_score_for

logger = logging.getLogger(__name__)

_MAX_FINDINGS = 10_000
_SCORED = dict.fromkeys(
    ("severity", "confidence_score", "kev", "reachable", "verified", "package", "installed_version"), 1
)


def tier_for(finding: dict[str, Any], status: T) -> dict[str, Any]:
    """``$set`` fields that move the finding in or out of "needs review"; empty if it stays."""
    if pending_dismissal(finding):
        return {}
    if status == T.FALSE_POSITIVE:
        reason = review_reason({**finding, "triage_status": status.value})
        return {"triage_tier": NEEDS_REVIEW, "review_reason": reason}
    if status in (T.CONFIRMED, T.REMEDIATION, T.OPEN):
        return {"triage_tier": None, "review_reason": None}
    return {}


async def refresh_scan(
    db: Any, git: Any, collection: str, scan_id: str | None, background: BackgroundTasks
) -> None:
    """A pull request's check is published again; a repository scan is recounted."""
    if collection == PULL_REQUEST_FINDINGS:
        background.add_task(after_decision, db, git, scan_id)
    else:
        await recount_scan(db, scan_id)


async def record_event(db: Any, event: dict[str, Any], action: str, diff: dict[str, Any]) -> None:
    """One decision, in the finding's history and in the audit trail."""
    await db.finding_triage_events.insert_one({**event, "id": f"tev_{uuid.uuid4().hex}"})
    logger.info("%s %s %s->%s by %s", action, event["finding_id"], event["from"], event["to"], event["actor"])
    await record_audit(action=action, target_type="finding", target_id=event["finding_id"], diff=diff)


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
    stored = await db.scans.find_one({"id": scan_id}, {"_id": 0, "security_score": 1, "scan_type": 1}) or {}
    # An unfinished scan has no grade to recompute, and a live or agent scan never had one.
    if stored.get("security_score", 0) is None or stored.get("scan_type") in UNSCORED_SCAN_TYPES:
        del update["security_score"]
    await db.scans.update_one({"id": scan_id}, {"$set": update})
