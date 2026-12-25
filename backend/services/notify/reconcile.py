"""The outbox: finished scans that nobody was told about yet.

No scan code calls the notification service, so a crash between a scan's end and
this loses nothing. Writes go in one order: deliveries (unique per destination
and scan), then the ledger, then ``notified_at``. Stopped anywhere, the next
pass repeats them without repeating a message.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from services.notify import emit_many, enabled, queue
from services.notify.digest import Digest, digest
from services.notify.jira.plan import over_cap, plan_scan
from services.notify.models import Event
from services.notify.presence import observe, presence
from services.scan_state import TERMINAL_STATES

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 5
_PER_PASS = 100
_LEDGER_CAP = 20_000
_ENDED = [*(state.value for state in TERMINAL_STATES), "timeout", "completed_with_warnings"]
_SCAN_FIELDS = {"_id": 0, "execution_report": 0, "attack_chains": 0, "discovered_endpoints": 0}


async def listening(raw: Any) -> dict[str, str]:
    """Tenant -> since when one of its destinations is on. No destination, no work."""
    query = {"enabled": True}
    fields = {"_id": 0, "tenant_id": 1, "enabled_at": 1}
    since: dict[str, str] = {}
    for doc in await raw.notify_destinations.find(query, fields).to_list(None):
        tenant, at = doc["tenant_id"], doc.get("enabled_at")
        if at and (tenant not in since or at < since[tenant]):
            since[tenant] = at
    return since


async def _record(db: Any, scan: dict[str, Any], found: Digest) -> None:
    for row in found.rows:
        key = {"repo_id": scan["repo_id"], "key": row["key"]}
        update = {"$set": {**row, "last_scan_id": scan["id"], "gone_at": None},
                  "$setOnInsert": {"first_scan_id": scan["id"]}}  # fmt: skip
        await db.notify_seen.update_one(key, update, upsert=True)


async def _mark_gone(db: Any, scan: dict[str, Any], found: Digest) -> None:
    if found.kind != "repository" or not found.default_branch:
        return
    query = {"repo_id": scan["repo_id"], "scan_kind": "repository", "gone_at": None}
    seen = observe(scan, found.findings, found.kind)
    for row in await db.notify_seen.find(query, {"_id": 0}).to_list(_LEDGER_CAP):
        if presence(row, scan, seen, default_branch=True) == "absent":
            gone = {"$set": {"gone_at": datetime.now(UTC).isoformat()}}
            await db.notify_seen.update_one({"repo_id": row["repo_id"], "key": row["key"]}, gone)


async def _done(db: Any, scan: dict[str, Any], **extra: Any) -> None:
    mark = {"notified_at": datetime.now(UTC).isoformat(), **extra}
    await db.scans.update_one({"id": scan["id"]}, {"$set": mark})


async def _tell(db: Any, scan: dict[str, Any], events: list[Event]) -> None:
    if not events:
        return
    if capped := await over_cap(db, scan["id"]):
        events = [
            e.model_copy(update={"counts": e.counts.model_copy(update={"over_ticket_cap": capped})})
            if e.counts
            else e
            for e in events
        ]
    await emit_many(db, events)


async def _handle(db: Any, scan: dict[str, Any]) -> None:
    repo = await db.repositories.find_one({"id": scan.get("repo_id")}, {"_id": 0, "id": 1, "branch": 1})
    if not repo:  # deleted meanwhile
        return
    found = await digest(db, scan, repo)
    try:
        await plan_scan(db, scan, found)  # before the ledger, which decides what is new
    finally:  # a fault in planning tickets must not hold back the message
        await _tell(db, scan, found.events)
    await _record(db, scan, found)
    await _mark_gone(db, scan, found)


async def _failed(db: Any, scan: dict[str, Any]) -> None:
    attempts = int(scan.get("notify_attempts") or 0) + 1
    logger.exception("Could not process scan %s for notifications (attempt %d)", scan["id"], attempts)
    if attempts >= MAX_ATTEMPTS:  # shown on the scan rather than retried for ever
        await _done(db, scan, notify_error="could_not_process", notify_attempts=attempts)
    else:
        await db.scans.update_one({"id": scan["id"]}, {"$set": {"notify_attempts": attempts}})


async def _tenant(db: Any, since: str) -> int:
    query = {"notified_at": {"$exists": False}, "completed_at": {"$gte": since}, "status": {"$in": _ENDED}}
    scans = await db.scans.find(query, _SCAN_FIELDS).sort("completed_at", 1).to_list(_PER_PASS)
    waiting: set[str] = set()  # a repository's scans are told in order
    handled = 0
    for scan in scans:
        if scan.get("repo_id") in waiting:
            continue
        try:
            await _handle(db, scan)
        except Exception:
            waiting.add(scan.get("repo_id"))
            await _failed(db, scan)
        else:
            await _done(db, scan)
            handled += 1
    return handled


async def run(raw: Any) -> int:
    """One pass over every tenant that has a destination; returns the scans handled."""
    if not enabled():
        return 0
    handled = 0
    for tenant, since in (await listening(raw)).items():
        handled += await _tenant(queue.tenant_database(raw, tenant), since)
    return handled
