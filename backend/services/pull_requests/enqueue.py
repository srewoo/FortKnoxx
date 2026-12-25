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

from .manual import API

# Code style and licences are left to the scan of the whole repository.
CATEGORIES = ("sast", "secrets", "dependencies", "iac")
# Cheap checks made for what pull requests change, which no category above holds.
ALSO_SCANNERS = (
    "enable_ci_workflow_scanner",
    "enable_agent_skill_scanner",
    "enable_dependency_confusion_scanner",
)
_DONE_OR_RUNNING = [*ACTIVE_STATUSES, ScanState.COMPLETED.value, ScanState.PARTIAL.value]


async def _supersede(db: Any, repo_id: str, number: int, head_sha: str, source: str) -> None:
    """Nobody waits for the result of an outdated commit any more.

    An API caller names any commit it likes, so it never stops a webhook's scan.
    """
    await db.scans.update_many(
        {
            **({"pull_request.source": API} if source == API else {}),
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


def _sameness(pull: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """What makes two requests one scan, besides the commit: as a query and as part of the name.

    The webhook's scan is never replaced by one a caller set up, so each is
    repeated on its own; a caller's also differs by what it compares and how.
    """
    if pull["source"] != API:
        return {"pull_request.source": {"$ne": API}}, ""
    query = {
        "pull_request.source": API,
        "pull_request.base_ref": pull["base_ref"],
        "profile": pull["profile"],
    }
    return query, f":{API}:{pull['base_ref']}:{pull['profile']}"


async def _insert_once(db: Any, document: dict[str, Any]) -> tuple[str, bool]:
    """Store the scan unless this commit is being scanned or was; returns the scan id and whether it is new.

    Two deliveries of one webhook can arrive together. The ``_id`` names the
    commit and how often scanning it has failed, so the database lets one through.
    """
    pull = document["pull_request"]
    query, suffix = _sameness({**pull, "profile": document["profile"]})
    same = {
        **query,
        "repo_id": document["repo_id"],
        "scan_type": "pull_request",
        "pull_request.number": pull["number"],
        "pull_request.head_sha": pull["head_sha"],
    }
    if earlier := await db.scans.find_one({**same, "status": {"$in": _DONE_OR_RUNNING}}, {"_id": 0, "id": 1}):
        return earlier["id"], False
    failures = await db.scans.count_documents({**same, "status": {"$nin": _DONE_OR_RUNNING}})
    name = (
        f"pr:{current_tenant()}:{document['repo_id']}:{pull['number']}:{pull['head_sha']}:{failures}{suffix}"
    )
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
    source: str = API,
) -> tuple[str, bool]:
    """Returns the scan id and whether it is new. The same commit is scanned once per pull request.

    ``source``: WEBHOOK only for what the Git host itself asked for.
    Raises CloneError for a branch name git would not accept.
    """
    base_ref = base_ref or repo.get("branch") or "main"
    for ref in (base_ref, head_sha or head_ref):
        refspec(ref)
    scan_id = str(uuid.uuid4())
    document = _document(repo, scan_id, base_ref, head_ref, head_sha, number, profile)
    document["pull_request"]["source"] = source
    if not (number and head_sha):
        await db.scans.insert_one(document)
        return scan_id, True
    stored = await _insert_once(db, document)
    await _supersede(db, repo["id"], number, head_sha, source)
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
