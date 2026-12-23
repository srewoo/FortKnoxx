"""Queue the scan of a pull request."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from pymongo.errors import DuplicateKeyError

from auth.principal import current_tenant
from services import scan_queue
from services.scan_categories import required_for
from services.scan_pipeline.repo_clone import refspec
from services.scan_state import ACTIVE_STATUSES, ScanState

# Code style and licences are left to the scan of the whole repository.
CATEGORIES = ("sast", "secrets", "dependencies", "iac")
_DONE_OR_RUNNING = [*ACTIVE_STATUSES, ScanState.COMPLETED.value, ScanState.PARTIAL.value]


async def _supersede(db: Any, repo_id: str, number: int, head_sha: str) -> None:
    """Nobody waits for the result of an outdated commit any more."""
    await db.scans.update_many(
        {
            "repo_id": repo_id,
            "scan_type": "pull_request",
            "pull_request.number": number,
            "pull_request.head_sha": {"$ne": head_sha},
            "status": {"$in": list(ACTIVE_STATUSES)},
        },
        {
            "$set": {
                "status": ScanState.CANCELLED.value,
                "error_message": "A newer commit was pushed",
                "completed_at": datetime.now(UTC).isoformat(),
            }
        },
    )


async def _insert_once(db: Any, document: dict[str, Any]) -> tuple[str, bool]:
    """Store the scan unless this commit is being scanned or was; returns the scan id and whether it is new.

    Two deliveries of one webhook can arrive together. The ``_id`` names the
    commit and how often scanning it has failed, so the database lets one through.
    """
    pull = document["pull_request"]
    same = {
        "repo_id": document["repo_id"],
        "scan_type": "pull_request",
        "pull_request.number": pull["number"],
        "pull_request.head_sha": pull["head_sha"],
    }
    if earlier := await db.scans.find_one({**same, "status": {"$in": _DONE_OR_RUNNING}}, {"_id": 0, "id": 1}):
        return earlier["id"], False
    failures = await db.scans.count_documents({**same, "status": {"$nin": _DONE_OR_RUNNING}})
    name = f"pr:{current_tenant()}:{document['repo_id']}:{pull['number']}:{pull['head_sha']}:{failures}"
    try:
        await db.scans.insert_one({"_id": name, **document})
    except DuplicateKeyError:
        return (await db.scans.find_one({"_id": name}, {"id": 1}))["id"], False
    return document["id"], True


async def enqueue_pull_request(
    db: Any,
    repo: dict[str, Any],
    *,
    base_ref: str | None,
    head_ref: str | None = None,
    head_sha: str | None = None,
    number: int | None = None,
    profile: str | None = None,
) -> tuple[str, bool]:
    """Returns the scan id and whether it is new. The same commit is scanned once per pull request.

    Raises CloneError for a branch name git would not accept.
    """
    base_ref = base_ref or repo.get("branch") or "main"
    for ref in (base_ref, head_sha or head_ref):
        refspec(ref)
    scan_id = str(uuid.uuid4())
    document = _document(repo, scan_id, base_ref, head_ref, head_sha, number, profile)
    if not (number and head_sha):
        await db.scans.insert_one(document)
        return scan_id, True
    stored = await _insert_once(db, document)
    await _supersede(db, repo["id"], number, head_sha)
    return stored


def _document(
    repo: dict[str, Any], scan_id: str, base_ref: str, head_ref: str | None, head_sha: str | None,
    number: int | None, profile: str | None,
) -> dict[str, Any]:  # fmt: skip
    return {
        "id": scan_id,
        "repo_id": repo["id"],
        "status": ScanState.QUEUED.value,
        "scan_type": "pull_request",
        "profile": profile,
        "started_at": datetime.now(UTC).isoformat(),
        "pull_request": {
            "number": number,
            "base_ref": base_ref,
            "head_ref": head_ref,
            "head_sha": head_sha,
        },
        "job": scan_queue.new_job(
            "pull_request",
            priority=scan_queue.PULL_REQUEST_PRIORITY,
            required=sorted(required_for(CATEGORIES)),
        ),
    }
