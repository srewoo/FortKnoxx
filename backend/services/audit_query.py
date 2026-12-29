"""One page of the audit trail, newest first, with the actors' names joined on read.

Names are not stored in audit rows, so erasing a user erases them here too.
"""

from __future__ import annotations

import base64
import binascii
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class BadCursor(ValueError):
    pass


class AuditFilter(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str | None = Field(default=None, max_length=100)
    actor_id: str | None = Field(default=None, max_length=100)
    target_id: str | None = Field(default=None, max_length=200)
    since: datetime | None = None
    until: datetime | None = None
    cursor: str | None = Field(default=None, max_length=300)
    limit: int = Field(default=50, ge=1, le=200)


def _encode(row: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(f"{row['ts'].isoformat()}|{row['_id']}".encode()).decode()


def _after(cursor: str) -> dict[str, Any]:
    try:
        stamp, row_id = base64.urlsafe_b64decode(cursor.encode()).decode().split("|", 1)
        ts = datetime.fromisoformat(stamp)
    except (ValueError, binascii.Error) as exc:
        raise BadCursor("cursor is not one this API gave out") from exc
    return {"$or": [{"ts": {"$lt": ts}}, {"ts": ts, "_id": {"$lt": row_id}}]}


def _query(wanted: AuditFilter) -> dict[str, Any]:
    exact = {"action": wanted.action, "actor_id": wanted.actor_id, "target_id": wanted.target_id}
    query: dict[str, Any] = {k: v for k, v in exact.items() if v}
    window = {op: when for op, when in (("$gte", wanted.since), ("$lte", wanted.until)) if when}
    if window:
        query["ts"] = window
    return query | (_after(wanted.cursor) if wanted.cursor else {})


async def _labels(db: Any, rows: list[dict[str, Any]]) -> dict[str, str | None]:
    ids = sorted({r["actor_id"] for r in rows if str(r.get("actor_id", "")).startswith("usr_")})
    if not ids:
        return {}
    users = await db.users.find({"_id": {"$in": ids}}).to_list(len(ids))
    return {u["_id"]: u.get("display_name") or u.get("email") for u in users}


async def page(db: Any, wanted: AuditFilter) -> dict[str, Any]:
    """``db`` is the caller's tenant-scoped handle."""
    cursor = db.audit_log.find(_query(wanted)).sort([("ts", -1), ("_id", -1)])
    rows = await cursor.limit(wanted.limit + 1).to_list(wanted.limit + 1)
    more, rows = len(rows) > wanted.limit, rows[: wanted.limit]
    names = await _labels(db, rows)
    fields = ("ts", "action", "actor_id", "actor_kind", "target_type", "target_id", "diff", "ip")
    data = [
        {"id": r["_id"], "actor_label": names.get(r.get("actor_id")), **{f: r.get(f) for f in fields}}
        for r in rows
    ]
    return {"data": data, "meta": {"next_cursor": _encode(rows[-1]) if more else None}}
