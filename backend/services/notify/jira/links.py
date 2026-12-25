"""``ticket_links``: which issue stands for which finding. Never part of a finding."""

from __future__ import annotations

import hashlib
import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from services.notify import queue

MAX_KEYS = 500


def issue_label(install: str, tenant: str, destination_id: str, repo_id: str, group_key: str) -> str:
    """Names the repository and installation too: a fork, or a second FortKnoxx sharing
    the project, must not adopt this one's issue."""
    raw = "\x00".join((install, tenant, destination_id, repo_id, group_key))
    return f"fkx-{hashlib.sha256(raw.encode()).hexdigest()[:20]}"


def keys_of_members(members: Sequence[dict[str, Any]], old: Sequence[str] = ()) -> list[str]:
    """Old names stay, newest last: a finding that moves back is still the same one."""
    names = [*old, *(alias for member in members for alias in member["aliases"])]
    return list(dict.fromkeys(names))[-MAX_KEYS:]


async def find(
    db: Any, destination_id: str, repo_id: str, group_key: str, keys: Sequence[str] = ()
) -> dict[str, Any] | None:
    where = {"destination_id": destination_id, "repo_id": repo_id}
    found = await db.ticket_links.find_one({**where, "group_key": group_key}, {"_id": 0})
    if found or not keys:
        return found
    return await db.ticket_links.find_one({**where, "keys": {"$in": list(keys)}}, {"_id": 0})


async def insert(db: Any, link: dict[str, Any]) -> bool:
    """False if a link for this group exists already."""
    from pymongo.errors import DuplicateKeyError

    try:
        await db.ticket_links.insert_one(dict(link))
    except DuplicateKeyError:
        return False
    return True


def new_link(
    *, destination_id: str, repo_id: str, group_key: str, project_key: str, members: list[dict[str, Any]],
    severity: str,
) -> dict[str, Any]:  # fmt: skip
    return {
        "id": str(uuid.uuid4()), "destination_id": destination_id, "repo_id": repo_id,
        "group_key": group_key, "keys": keys_of_members(members, [group_key]), "members": members,
        "project_key": project_key, "severity": severity, "state": "creating", "creating_at": time.time(),
        "issue_id": None, "issue_key": None, "url": None, "status_name": None, "status_category": None,
        "resolution": None, "synced_at": None, "sync_error": None, "absent_told": False, "done_told": False,
        "created_at": datetime.now(UTC).isoformat(),
    }  # fmt: skip


async def change(db: Any, link_id: str, **fields: Any) -> None:
    await db.ticket_links.update_one({"id": link_id}, {"$set": fields})


async def leave_behind(db: Any, destination_id: str) -> None:
    """Issue ids mean nothing on another Jira: nothing more is written to or read from them."""
    query = {"destination_id": destination_id, "state": "open"}
    await db.ticket_links.update_many(
        query, {"$set": {"state": "missing", "sync_error": "destination_moved"}}
    )


async def comment_later(
    db: Any, link: dict[str, Any], *, scan_id: str, reason: str, blocks: list[tuple[bool, str]]
) -> None:
    """One comment per issue, scan and reason, however often the scan is looked at."""
    delivery = queue.new_delivery(
        delivery_id=str(uuid.uuid4()), destination_id=link["destination_id"], op="jira_comment",
        dedupe_key=f"jc:{link['id']}:{scan_id}:{reason}", events=[], repo_id=link["repo_id"],
        scan_id=scan_id, payload={"link_id": link["id"], "blocks": [list(block) for block in blocks]},
    )  # fmt: skip
    await queue.enqueue(db, delivery)
