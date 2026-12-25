"""What became of the messages: the delivery log and the line on a scan."""

from __future__ import annotations

import base64
import json
from collections import Counter
from typing import Any

from services.notify import queue

# Never the payload: it is finding text, and the log is about delivery.
_LISTED = ("id", "destination_id", "repo_id", "scan_id", "op", "events", "state", "attempts",
           "last_error", "skipped_reason", "created_at", "delivered_at", "next_attempt_at")  # fmt: skip
_SCAN_CAP = 20_000


class BadCursor(ValueError):
    pass


class NotRetryable(ValueError):
    """The message says why and is safe to show."""


def _cursor(row: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps([row["created_at"], row["id"]]).encode()).decode()


def _after(cursor: str) -> dict[str, Any]:
    try:
        created, row_id = json.loads(base64.b64decode(cursor.encode(), altchars=b"-_", validate=True))
    except (ValueError, TypeError) as exc:
        raise BadCursor("Unknown cursor") from exc
    if not isinstance(created, str) or not isinstance(row_id, str):
        raise BadCursor("Unknown cursor")
    return {"$or": [{"created_at": {"$lt": created}}, {"created_at": created, "id": {"$lt": row_id}}]}


async def deliveries(
    db: Any, *, state: str | None, destination_id: str | None, cursor: str | None, limit: int
) -> tuple[list[dict[str, Any]], str | None]:
    """Newest first."""
    query: dict[str, Any] = _after(cursor) if cursor else {}
    query |= {k: v for k, v in (("state", state), ("destination_id", destination_id)) if v}
    found = db.notify_deliveries.find(query, {"_id": 0, "payload": 0})
    rows = await found.sort([("created_at", -1), ("id", -1)]).limit(limit + 1).to_list(limit + 1)
    following = _cursor(rows[limit - 1]) if len(rows) > limit else None
    return [{name: row.get(name) for name in _LISTED} for row in rows[:limit]], following


async def retry(db: Any, delivery_id: str) -> bool:
    """False if there is no such delivery."""
    row = await db.notify_deliveries.find_one(
        {"id": delivery_id}, {"_id": 0, "destination_id": 1, "state": 1}
    )
    if not row:
        return False
    query = {"id": row["destination_id"]}
    destination = await db.notify_destinations.find_one(query, {"_id": 0, "enabled": 1})
    if destination is None:
        raise NotRetryable("The destination of this delivery was deleted")
    if not destination.get("enabled"):  # it would wait for ever, neither sent nor expired
        raise NotRetryable("The destination of this delivery is switched off: switch it on first")
    if not await queue.retry(db, delivery_id):
        raise NotRetryable(f"Only a dead delivery can be retried; this one is {row['state']}")
    return True


async def scan_summary(db: Any, scan: dict[str, Any]) -> dict[str, Any]:
    """``accepted``: the other side took it, which is not proof that anyone saw it."""
    query = {"scan_id": scan["id"]}
    rows = await db.notify_deliveries.find(query, {"_id": 0, "state": 1, "skipped_reason": 1}).to_list(
        _SCAN_CAP
    )
    states = Counter(row["state"] for row in rows)
    skipped = Counter(row.get("skipped_reason") or "unknown" for row in rows if row["state"] == "skipped")
    return {
        "accepted": states["delivered"],
        "pending": states["pending"] + states["sending"],
        "dead": states["dead"],
        "skipped": [{"reason": reason, "count": count} for reason, count in sorted(skipped.items())],
        "processed_at": scan.get("notified_at"),
        "error": scan.get("notify_error"),
    }
