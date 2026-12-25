"""Carry a reviewer's answer to every copy of the requested finding (later scans inherit requests)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import BackgroundTasks

from services.finding_store import COLLECTIONS
from services.finding_triage import TriageStatus as T
from services.triage_effects import record_event, refresh_scan, tier_for

_MAX_COPIES = 1000


def _changes(finding: dict[str, Any], decided: dict[str, Any], approve: bool) -> dict[str, Any]:
    record = {**finding["dismissal"], **decided}
    update: dict[str, Any] = {"dismissal": record, "triage_updated_at": decided["decided_at"]}
    if approve:
        return {**update, **tier_for({**finding, **update}, T(record["status"]))}
    return {**update, "triage_status": record["previous_status"], "triage_reason": decided["decision_reason"]}


def _event(finding: dict[str, Any], update: dict[str, Any], actor: str, kind: str) -> dict[str, Any]:
    record = update["dismissal"]
    return {
        "finding_id": finding["id"],
        "repo_id": finding.get("repo_id"),
        "from": finding.get("triage_status"),
        "to": update.get("triage_status") or finding.get("triage_status"),
        "actor": actor,
        "reason": record.get("decision_reason"),
        "approval_id": None,
        "at": record["decided_at"],
        "dismissal": kind,
        "dismissal_id": record["id"],
    }


async def settle(
    db: Any,
    git: Any,
    background: BackgroundTasks,
    request_id: str,
    *,
    approve: bool,
    actor: str,
    reason: str | None,
    kind: str | None = None,
) -> int:
    """Apply the decision to all findings still waiting on ``request_id``; returns how many."""
    decided = {
        "state": "approved" if approve else "rejected",
        "decided_by": actor,
        "decided_at": datetime.now(UTC).isoformat(),
        "decision_reason": (reason or "").strip() or None,
    }
    waiting = {"dismissal.id": request_id, "dismissal.state": "pending"}
    settled, scans = 0, set()
    for name in COLLECTIONS:
        for finding in await db[name].find(waiting, {"_id": 0}).to_list(_MAX_COPIES):
            update = _changes(finding, decided, approve)
            result = await db[name].update_one({"id": finding["id"], **waiting}, {"$set": update})
            if not result.matched_count:
                continue  # decided by someone else in the meantime
            settled += 1
            scans.add((name, finding.get("scan_id")))
            word = kind or decided["state"]
            await record_event(
                db,
                _event(finding, update, actor, word),
                f"finding.dismissal_{decided['state']}",
                {"actor": actor, "reason": decided["decision_reason"], "request_id": request_id, "how": word},
            )
    for name, scan_id in scans:
        await refresh_scan(db, git, name, scan_id, background)
    return settled
