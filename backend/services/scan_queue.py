"""The queue of repository, pull-request and live scans, kept in the ``scans`` collection.

A scan document with a ``job`` is the queue entry, so there is no second record
that could disagree with it. A worker claims an entry atomically and holds a
lease that it renews; when the worker dies the lease runs out and the scan is
started again. A live (DAST) scan is queued only when its request holds no login
details (``services.live_jobs``): those must not be stored.
"""

from __future__ import annotations

import logging
import os
import socket
import time
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from typing import Any

from services.scan_state import ACTIVE_STATUSES, TERMINAL_STATES, ScanState

logger = logging.getLogger(__name__)

LEASE_S = 300
OVERDUE_S = 600  # after waiting this long, a scan goes before pull requests too
MAX_ATTEMPTS = 2  # a scan that takes the worker down twice would do it again
PULL_REQUEST_PRIORITY, NORMAL_PRIORITY = 10, 0
_IS_JOB = {"job": {"$exists": True}}
_CLAIMED = [status for status in ACTIVE_STATUSES if status != ScanState.QUEUED.value]


def worker_name() -> str:
    return f"{socket.gethostname()}:{os.getpid()}"


class ScanTakenAway(Exception):
    """This scan was cancelled or belongs to another worker now: stop, and write nothing more."""


# (worker, attempt) while a queued scan runs. Everything it writes is limited to them.
_holder: ContextVar[tuple[str, int] | None] = ContextVar("scan_holder", default=None)


def hold(scan: dict[str, Any]) -> None:
    """The current task works on ``scan``, as it was claimed."""
    _holder.set(((scan.get("lease") or {}).get("worker"), scan["job"].get("attempts", 0)))


def still_held() -> dict[str, Any]:
    """Filter for the scan's own document: not cancelled, and not given to anyone else."""
    holder = _holder.get()
    mine = {"lease.worker": holder[0], "job.attempts": holder[1]} if holder and holder[0] else {}
    return {"status": {"$ne": ScanState.CANCELLED.value}, **mine}


async def write(db: Any, scan_id: str, update: dict[str, Any]) -> None:
    """Change the running scan's document. Raises ScanTakenAway if it is no longer ours."""
    result = await db.scans.update_one({"id": scan_id, **still_held()}, {"$set": update})
    if result is not None and not result.matched_count:
        raise ScanTakenAway(scan_id)


def new_job(kind: str, *, priority: int = NORMAL_PRIORITY, **options: Any) -> dict[str, Any]:
    return {"kind": kind, "priority": priority, "attempts": 0, **options}


def checkout_name(scan: dict[str, Any]) -> str:
    """A folder per attempt, so overlapping scans can't delete each other's files.

    Ends in the scan's id: ``scan_recovery`` recognises leftovers by it.
    """
    return f"{scan['repo_id']}-{scan['job'].get('attempts', 1)}-{scan['id'][:8]}"


async def ensure_indexes(db: Any) -> None:
    await db.scans.create_index([("status", 1), ("job.priority", -1), ("started_at", 1)])
    await db.scan_checkpoints.create_index([("scan_id", 1), ("scanner", 1)])


async def claim(db: Any, worker: str) -> dict[str, Any] | None:
    """Take the most urgent queued scan; None if there is nothing to do."""
    overdue = (datetime.now(UTC) - timedelta(seconds=OVERDUE_S)).isoformat()
    first = await _claim(db, worker, {"started_at": {"$lt": overdue}}, [("started_at", 1)])
    return first or await _claim(db, worker, {}, [("job.priority", -1), ("started_at", 1)])


async def _claim(
    db: Any, worker: str, extra: dict[str, Any], order: list[tuple[str, int]]
) -> dict[str, Any] | None:
    from pymongo import ReturnDocument

    return await db.scans.find_one_and_update(
        {"status": ScanState.QUEUED.value, **_IS_JOB, **extra},
        {
            "$set": {
                "status": ScanState.RUNNING.value,
                "lease": {"worker": worker, "until": time.time() + LEASE_S},
            },
            "$inc": {"job.attempts": 1},
        },
        sort=order,
        return_document=ReturnDocument.AFTER,
    )


def _mine(scan: dict[str, Any], worker: str) -> dict[str, Any]:
    return {
        "id": scan["id"],
        "tenant_id": scan.get("tenant_id"),
        "lease.worker": worker,
        "status": {"$in": _CLAIMED},
    }


async def renew(db: Any, scan: dict[str, Any], worker: str) -> bool:
    """False if the scan was cancelled, or given to another worker. True once its result is stored."""
    held = {"id": scan["id"], "tenant_id": scan.get("tenant_id"), "lease.worker": worker}
    result = await db.scans.update_one(
        {**held, "status": {"$ne": ScanState.CANCELLED.value}},
        {"$set": {"lease.until": time.time() + LEASE_S}},
    )
    if result.matched_count:
        return True
    # Telling the pull request and webhooks comes after the result, when the lease is gone already.
    ended = [s.value for s in TERMINAL_STATES if s is not ScanState.CANCELLED]
    this = {"id": scan["id"], "tenant_id": scan.get("tenant_id"), "job.attempts": scan["job"].get("attempts")}
    return await db.scans.find_one({**this, "status": {"$in": ended}}, {"_id": 0, "id": 1}) is not None


async def give_back(db: Any, scan: dict[str, Any], worker: str) -> None:
    """The server is stopping: queue the scan again, without counting this attempt."""
    await db.scans.update_one(
        _mine(scan, worker),
        {"$set": {"status": ScanState.QUEUED.value, "lease": None}, "$inc": {"job.attempts": -1}},
    )


def _owner_is_gone(lease: dict[str, Any], worker: str) -> bool:
    """True if the lease belongs to a process of this machine that no longer runs."""
    host, _, pid = str(lease.get("worker") or "").rpartition(":")
    if host != socket.gethostname() or not pid.isdigit():
        return False
    if lease["worker"] == worker:  # a restarted container gets the same name and process id
        return True
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


async def requeue_abandoned(db: Any, worker: str, *, starting: bool = False) -> list[dict[str, Any]]:
    """Queue scans whose worker died. Returns those that keep failing and were given up.

    ``starting``: this worker holds nothing yet, so it needn't wait for the
    leases of processes on this machine that are gone.
    """
    query = {"status": {"$in": _CLAIMED}, **_IS_JOB}
    given_up = []
    for scan in await db.scans.find(query).to_list(1000):
        lease = scan.get("lease") or {}
        expired = (lease.get("until") or 0) < time.time()
        if not expired and not (starting and _owner_is_gone(lease, worker)):
            continue
        again = scan["job"].get("attempts", 0) < MAX_ATTEMPTS
        change = {"status": ScanState.QUEUED.value, "lease": None}
        if not again:
            change = {
                "status": ScanState.FAILED.value,
                "completed_at": datetime.now(UTC).isoformat(),
                "error_message": "The scan was interrupted twice, for example by running out of memory",
            }
        same = {"id": scan["id"], "tenant_id": scan.get("tenant_id"), "lease": scan.get("lease")}
        result = await db.scans.update_one(same, {"$set": change})
        if not result.matched_count:
            continue
        if not again:
            given_up.append(scan)
        if not again and scan["job"]["kind"] == "repository":
            await db.repositories.update_one(
                {"id": scan["repo_id"], "tenant_id": scan.get("tenant_id")},
                {"$set": {"scan_status": ScanState.FAILED.value}},
            )
        logger.warning("Scan %s lost its worker; %s", scan["id"], "queued again" if again else "given up")
    return given_up
