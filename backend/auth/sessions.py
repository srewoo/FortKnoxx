"""Server-side sessions. The cookie holds a random id; only its hash is stored."""

from __future__ import annotations

import hashlib
import os
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

_TOUCH_EVERY = timedelta(minutes=1)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def _positive(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip() or str(default)
    if not raw.isdigit() or int(raw) == 0:
        raise ValueError(f"{name} must be a whole number above 0, got {raw!r}")
    return int(raw)


def idle_timeout() -> timedelta:
    return timedelta(minutes=_positive("FORTKNOXX_SESSION_IDLE_MINUTES", 30))


def absolute_timeout() -> timedelta:
    return timedelta(hours=_positive("FORTKNOXX_SESSION_ABSOLUTE_HOURS", 8))


def aware(value: datetime) -> datetime:
    """Motor hands back naive datetimes that mean UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def create(
    db: Any, *, method: str, tenant_id: str, expires_at: datetime | None = None, **who: Any
) -> str:
    """Store a new session and return the cookie value. ``who`` is user_id or token_hash."""
    value, now = secrets.token_urlsafe(32), datetime.now(UTC)
    limit = now + absolute_timeout()
    await db.sessions.insert_one({
        "_id": digest(value), "method": method, "tenant_id": tenant_id, "csrf_token": secrets.token_urlsafe(32),
        "created_at": now, "last_seen_at": now, "expires_at": min(expires_at or limit, limit),
        "revoked_at": None, **who,
    })  # fmt: skip
    return value


async def find_live(db: Any, value: str) -> dict[str, Any] | None:
    """The unrevoked session within both time limits. Checked here: the TTL index deletes late."""
    doc = await db.sessions.find_one({"_id": digest(value)})
    now = datetime.now(UTC)
    if not doc or doc.get("revoked_at") or aware(doc["expires_at"]) <= now:
        return None
    seen = aware(doc["last_seen_at"])
    if now - seen >= idle_timeout():
        return None
    if now - seen >= _TOUCH_EVERY:
        await db.sessions.update_one({"_id": doc["_id"]}, {"$set": {"last_seen_at": now}})
    return doc


async def revoke(db: Any, session_id: str, reason: str) -> None:
    await db.sessions.update_one(
        {"_id": session_id, "revoked_at": None},
        {"$set": {"revoked_at": datetime.now(UTC), "revoked_reason": reason}},
    )


async def revoke_user(db: Any, user_id: str, reason: str) -> None:
    await db.sessions.update_many(
        {"user_id": user_id, "revoked_at": None},
        {"$set": {"revoked_at": datetime.now(UTC), "revoked_reason": reason}},
    )
