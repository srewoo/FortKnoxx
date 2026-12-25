"""End the scans that were cut off when the server stopped.

Scans run inside the server process, so a killed server leaves them "scanning"
forever and their checkouts (with the clone token in ``.git/config``) on disk.

A stopping server finishes its running scan first, while its replacement is
already up. A lock file held for the life of the process tells the two cases
apart: recovery waits until the previous server on this machine is gone. It
does not see servers on other machines; run one server per database.
"""

from __future__ import annotations

import asyncio
import fcntl
import logging
import re
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from services.scan_pipeline.repo_clone import clone_base_dir
from services.scan_queue import checkout_name
from services.scan_state import ACTIVE_STATUSES, ScanState

logger = logging.getLogger(__name__)

MESSAGE = "The server was restarted during this scan. Start the scan again."
_RETRY_SECONDS = 15
_CHECKOUT = re.compile(r"-[0-9a-f]{8}$")  # "<repository>-<scan>", see scan_start and autofix


def acquire_lock(base: Path) -> IO[str] | None:
    """Hold the lock until this process ends, or None while another server has it."""
    handle = open(base / ".server.lock", "w")  # noqa: SIM115 - open for the process's lifetime
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    return handle


def remove_checkouts(base: Path, before: datetime, in_use: frozenset[str] = frozenset()) -> int:
    """Delete the checkouts of ended scans; ones made since ``before`` are in use.

    ``in_use``: names of checkouts that a separate worker process is working with.
    """
    removed = 0
    for path in base.iterdir():
        is_checkout = path.is_dir() and not path.is_symlink() and _CHECKOUT.search(path.name)
        if path.name.endswith(tuple(in_use)):  # may have the tenant in front
            continue
        if is_checkout and path.stat().st_mtime < before.timestamp():
            shutil.rmtree(path, ignore_errors=True)
            removed += 1
    return removed


async def end_interrupted_scans(db: Any, before: datetime) -> int:
    """Mark scans started before ``before`` as failed, in all tenants, and free their repositories."""
    active = {"$in": list(ACTIVE_STATUSES)}
    # Runners execute their jobs elsewhere, and queued scans (services/scan_queue.py) resume by themselves.
    in_server = {"status": active, "execution": {"$ne": "runner"}, "job": {"$exists": False}}
    ended = await db.scans.update_many(
        {**in_server, "started_at": {"$lt": before.isoformat()}},
        {
            "$set": {
                "status": ScanState.FAILED.value,
                "error_message": MESSAGE,
                "completed_at": datetime.now(UTC).isoformat(),
            }
        },
    )
    # Repositories first: a scan is stored before its repository is marked, so
    # one that starts right now can't look like a repository without a scan.
    marked = await db.repositories.find({"scan_status": active}).to_list(None)
    others = {"status": active, "scan_type": {"$ne": "pull_request"}}
    running = {(s.get("tenant_id"), s["repo_id"]) for s in await db.scans.find(others).to_list(None)}
    for repo in marked:
        if (repo.get("tenant_id"), repo["id"]) not in running:
            await db.repositories.update_one(
                {"id": repo["id"], "tenant_id": repo.get("tenant_id"), "scan_status": active},
                {"$set": {"scan_status": ScanState.FAILED.value}},
            )
    return ended.modified_count


async def end_interrupted_verifications(db: Any, before: datetime) -> None:
    """Re-checks of findings run inside the server, so none survives it."""
    result = await db.vulnerabilities.update_many(
        {
            "validation_status": "pending_validation",
            "$or": [
                {"verification_requested_at": {"$exists": False}},
                {"verification_requested_at": {"$lt": before.isoformat()}},
            ],
        },
        {"$set": {"validation_status": "validation_interrupted", "verification_evidence": MESSAGE}},
    )
    if result.modified_count:
        logger.warning("%d re-checks of findings were cut off by a restart", result.modified_count)


async def recover(db: Any, started: datetime, *, retry_seconds: float = _RETRY_SECONDS) -> IO[str]:
    """Clean up after the previous server once it has gone. Returns the lock; keep it referenced."""
    base = Path(clone_base_dir())
    while (lock := acquire_lock(base)) is None:
        logger.info("Another FortKnoxx server is still finishing its scans; checking again shortly")
        await asyncio.sleep(retry_seconds)
    ended = await end_interrupted_scans(db, started)
    await end_interrupted_verifications(db, started)
    leased = {"status": {"$in": list(ACTIVE_STATUSES)}, "lease.until": {"$gt": time.time()}}
    in_use = frozenset(checkout_name(scan) for scan in await db.scans.find(leased).to_list(None))
    removed = await asyncio.to_thread(remove_checkouts, base, started, in_use)
    if ended or removed:
        logger.warning("Ended %d scans cut off by a restart, removed %d checkouts", ended, removed)
    return lock


async def _recover_logged(db: Any, started: datetime) -> IO[str] | None:
    try:
        return await recover(db, started)
    except Exception:  # the server is still useful without it
        logger.exception("Could not clean up after the previous server; its scans may look unfinished")
        return None


def start_recovery(db: Any) -> asyncio.Task:
    """Keep the returned task referenced: its result holds the lock."""
    return asyncio.create_task(_recover_logged(db, datetime.now(UTC)))
