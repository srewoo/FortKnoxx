"""Reads the status of linked issues, to show it. Writes to ``ticket_links`` only:
nothing Jira says reaches a finding, its triage status or the release gate."""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from typing import Any

from services.notify import enabled, queue
from services.notify.config import secret_of
from services.notify.content import clean
from services.notify.jira import client_for
from services.notify.jira.client import JiraClient, JiraError, checked_id
from services.notify.outbound import Outbound
from services.stored_secrets import UnreadableSecretError

logger = logging.getLogger(__name__)

EVERY_S = 900
_LINKS_CAP = 2000
_SINGLE_CAP = 50  # issues the search did not return, asked one by one
_BATCH = 100  # ids per search: what the projects hold besides ours does not matter
_FIELDS = "status,resolution,labels"
_CATEGORIES = frozenset({"new", "indeterminate", "done"})


def _status(fields: dict[str, Any]) -> dict[str, Any]:
    status = fields.get("status") or {}
    category = (status.get("statusCategory") or {}).get("key")
    resolution = (fields.get("resolution") or {}).get("name")
    return {
        "status_name": clean(status.get("name"), 60) or None,
        "status_category": category if category in _CATEGORIES else None,
        "resolution": clean(resolution, 60) or None,
        "synced_at": datetime.now(UTC).isoformat(),
        "sync_error": None,
    }


async def _listed(client: JiraClient, links: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Issue id -> fields, of the linked issues the search returns."""
    found: dict[str, dict[str, Any]] = {}
    for start in range(0, len(links), _BATCH):
        ids = ", ".join(checked_id(link["issue_id"]) for link in links[start : start + _BATCH])
        try:
            hits = await client.search(f"id in ({ids})", _FIELDS)
        except JiraError as exc:
            if exc.result.http_status != 400:
                raise
            continue  # an id it no longer knows may refuse the list: these are read one by one
        found |= {str(h.get("id")): h["fields"] for h in hits}
    return found


async def _read(client: JiraClient, links: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Link id -> what to store. A link not asked about this time is not in it."""
    by_id = await _listed(client, links)
    out, asked = {}, 0
    for link in links:
        fields = by_id.get(link["issue_id"])
        if fields is None and asked < _SINGLE_CAP:
            asked += 1
            try:
                fields = (await client.get_issue(link["issue_id"], _FIELDS))["fields"]
            except JiraError as exc:
                if exc.result.http_status != 404:
                    raise
                out[link["id"]] = {"state": "missing", "synced_at": datetime.now(UTC).isoformat()}
        if fields is not None:
            out[link["id"]] = _status(fields)
    return out


async def _failed(db: Any, doc: dict[str, Any], query: dict[str, Any], code: str, broken: bool) -> None:
    """The old status stays, with its age and why it could not be refreshed."""
    await db.ticket_links.update_many(query, {"$set": {"sync_error": code}})
    if broken:
        error = {"code": code, "http_status": None, "at": datetime.now(UTC).isoformat()}
        change = {"state": "broken", "last_error": error}
        unchanged = {"id": doc["id"], "updated_at": doc.get("updated_at")}
        await db.notify_destinations.update_one(unchanged, {"$set": change})
    logger.warning("Jira status not read: destination=%s code=%s", doc["id"], code)


async def _sync(db: Any, doc: dict[str, Any], outbound: Outbound) -> None:
    query = {"destination_id": doc["id"], "state": "open"}
    links = await db.ticket_links.find(query, {"_id": 0}).sort("synced_at", 1).to_list(_LINKS_CAP)
    if not links:
        return
    try:
        secret = secret_of(doc)
        if not secret:
            return await _failed(db, doc, query, "no_secret", True)
        changes = await _read(client_for(doc["config"], secret, outbound), links)
    except UnreadableSecretError:
        return await _failed(db, doc, query, "secret_unreadable", True)
    except JiraError as exc:
        return await _failed(db, doc, query, exc.result.code, exc.result.outcome == "broken")
    for link_id, change in changes.items():
        # Not if a person unlinked it while we were asking.
        await db.ticket_links.update_one({"id": link_id, "state": "open"}, {"$set": change})


async def run(raw: Any, *, outbound: Outbound | None = None, now: float | None = None) -> None:
    """Each Jira destination is asked at most every ``EVERY_S``."""
    if not enabled():
        return
    now = now or time.time()
    query = {"kind": "jira", "enabled": True, "state": "ok"}
    for doc in await raw.notify_destinations.find(query, {"_id": 0}).to_list(None):
        if (doc.get("next_sync_at") or 0) > now:
            continue
        db = queue.tenant_database(raw, doc["tenant_id"])
        await db.notify_destinations.update_one({"id": doc["id"]}, {"$set": {"next_sync_at": now + EVERY_S}})
        try:
            await _sync(db, doc, outbound or Outbound())
        except Exception:
            logger.exception("Jira status sync failed for destination %s", doc["id"])
