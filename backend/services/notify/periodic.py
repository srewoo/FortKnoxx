"""Accepted risks that run out soon: one digest per repository and day, each told once.

Only the newest finished scan of each kind counts, as one acceptance is copied
onto every later scan's findings.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

from services.finding_triage import TriageStatus
from services.notify import emit_many, enabled, queue, reconcile
from services.notify.identity import keys_of
from services.notify.models import Event, EventName
from services.notify.scan_facts import kind_of, on_default_branch

WARN_DAYS = 7
_RECENT_SCANS = 100


async def _newest_scans(db: Any, repo: dict[str, Any]) -> dict[str, str]:
    """Scan id -> kind: the latest finished scan of each kind on the default branch."""
    query = {"repo_id": repo["id"], "status": {"$in": ["completed", "partial"]}}
    fields = {"_id": 0, "id": 1, "scan_type": 1, "execution": 1, "job.branch": 1}
    scans = await db.scans.find(query, fields).sort("completed_at", -1).to_list(_RECENT_SCANS)
    newest: dict[str, str] = {}
    for scan in scans:
        kind = kind_of(scan)
        if kind != "pull_request" and kind not in newest and on_default_branch(scan, repo):
            newest[kind] = scan["id"]
    return {scan_id: kind for kind, scan_id in newest.items()}


async def _untold(db: Any, repo_id: str, scans: dict[str, str], now: datetime) -> dict[str, dict]:
    """Marker key -> finding, for acceptances ending soon that were not told yet."""
    window = {"$gt": now.isoformat(), "$lte": (now + timedelta(days=WARN_DAYS)).isoformat()}
    query = {"scan_id": {"$in": list(scans)}, "triage_status": TriageStatus.ACCEPTED_RISK.value,
             "risk_acceptance.expires_at": window}  # fmt: skip
    found: dict[str, dict] = {}
    for finding in await db.vulnerabilities.find(query, {"_id": 0}).to_list(1000):
        identity = keys_of(finding, scans[finding["scan_id"]])[-1]
        until = finding["risk_acceptance"]["expires_at"]
        found[f"risk:{hashlib.sha256(f'{identity}|{until}'.encode()).hexdigest()[:32]}"] = finding
    query = {"repo_id": repo_id, "key": {"$in": list(found)}}
    for row in await db.notify_seen.find(query, {"_id": 0, "key": 1}).to_list(None):
        found.pop(row["key"], None)
    return found


async def _warn(db: Any, repo: dict[str, Any], now: datetime) -> None:
    today = now.date().isoformat()
    if await db.notify_seen.find_one({"repo_id": repo["id"], "scan_kind": "risk", "on": today}):
        return
    scans = await _newest_scans(db, repo)
    untold = await _untold(db, repo["id"], scans, now) if scans else {}
    if not untold:
        return
    keys = sorted(untold)
    findings = [untold[key] for key in keys]
    kinds = {scans[f["scan_id"]] for f in findings}
    event = Event(
        name=EventName.RISK_EXPIRING,
        source=f"risk:{repo['id']}:{hashlib.sha256('|'.join(keys).encode()).hexdigest()[:16]}",
        repo_id=repo["id"],
        scan_id=findings[0]["scan_id"],
        # Any live finding among them: then no description of anything is sent.
        scan_kind="live" if kinds & {"live", "agent"} else "repository",
        findings=findings,
    )
    if await emit_many(db, [event]):  # nobody listening: try again while it still matters
        for key in keys:
            marker = {"$set": {"scan_kind": "risk", "on": today}}
            await db.notify_seen.update_one({"repo_id": repo["id"], "key": key}, marker, upsert=True)


async def expiring_risks(raw: Any, *, now: datetime | None = None) -> None:
    if not enabled():
        return
    now = now or datetime.now(UTC)
    for tenant in await reconcile.listening(raw):
        db = queue.tenant_database(raw, tenant)
        for repo in await db.repositories.find({}, {"_id": 0, "id": 1, "branch": 1}).to_list(None):
            await _warn(db, repo, now)
