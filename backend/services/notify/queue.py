"""The delivery queue in ``notify_deliveries``, run like the scan queue (ADR-017, ADR-031).

At least once: a claim is one atomic update with a lease, and whoever settles
must still hold it. ``raw`` is the unscoped database (the dispatcher serves every
tenant); ``db`` is a tenant-scoped one.
"""

from __future__ import annotations

import random
import time
from collections.abc import Collection
from datetime import UTC, datetime, timedelta
from typing import Any

from auth.models import UserRole
from auth.principal import Principal
from db_client.tenant_scope import TenantDatabase
from services.notify.models import Delivery, SendResult

LEASE_S = 120
BACKOFF_S = (30.0, 120.0, 600.0, 1800.0, 7200.0, 21600.0)  # then dead
MAX_LOST_LEASES = 6  # a delivery that takes its worker down this often would do it again
_HELD_S = 7 * 86400
_KEPT = {"delivered": timedelta(days=30), "skipped": timedelta(days=30), "dead": timedelta(days=90)}


def tenant_database(raw: Any, tenant_id: str) -> TenantDatabase:
    """The view background work has of one tenant."""
    system = Principal(
        token_id="notify",  # noqa: S106 - a label in logs, not a secret
        kind="service",
        tenant_id=tenant_id,
        role=UserRole.ADMIN,
    )
    return TenantDatabase(raw, system)


def _iso(at: float) -> str:
    return datetime.fromtimestamp(at, UTC).isoformat()


def ended(state: str) -> dict[str, Any]:
    # A date, not a string: the TTL index only removes documents by date.
    return {"state": state, "lease_until": None, "expire_at": datetime.now(UTC) + _KEPT[state]}


async def ensure_indexes(raw: Any) -> None:
    rows = raw.notify_deliveries
    await rows.create_index([("tenant_id", 1), ("destination_id", 1), ("dedupe_key", 1)], unique=True)
    await rows.create_index([("state", 1), ("next_attempt_at", 1)])
    await rows.create_index([("tenant_id", 1), ("id", 1)], unique=True)
    await rows.create_index([("tenant_id", 1), ("scan_id", 1)])
    await rows.create_index([("tenant_id", 1), ("repo_id", 1)])
    await rows.create_index([("tenant_id", 1), ("destination_id", 1), ("delivered_at", 1)])
    await rows.create_index("expire_at", expireAfterSeconds=0)
    await raw.notify_destinations.create_index([("tenant_id", 1), ("id", 1)], unique=True)
    await raw.scans.create_index([("tenant_id", 1), ("completed_at", 1)])  # the reconciler's query
    await raw.notify_seen.create_index([("tenant_id", 1), ("repo_id", 1), ("key", 1)], unique=True)
    links = [("tenant_id", 1), ("destination_id", 1), ("repo_id", 1), ("group_key", 1)]
    await raw.ticket_links.create_index(links, unique=True)
    await raw.ticket_links.create_index([("tenant_id", 1), ("repo_id", 1), ("keys", 1)])


def new_delivery(
    *,
    delivery_id: str,
    destination_id: str,
    dedupe_key: str,
    events: list[str],
    payload: dict[str, Any],
    repo_id: str | None = None,
    scan_id: str | None = None,
    op: str = "message",
) -> dict[str, Any]:
    return {
        "id": delivery_id, "destination_id": destination_id, "dedupe_key": dedupe_key, "events": events,
        "payload": payload, "repo_id": repo_id, "scan_id": scan_id, "op": op,
        "state": "pending", "attempts": 0, "next_attempt_at": time.time(), "lease_until": None,
        "last_error": None, "skipped_reason": None, "delivered_at": None, "expire_at": None,
        "created_at": datetime.now(UTC).isoformat(),
    }  # fmt: skip


async def enqueue(db: Any, delivery: dict[str, Any]) -> bool:
    """False if this destination already has a delivery for the same key."""
    from pymongo.errors import DuplicateKeyError

    try:
        await db.notify_deliveries.insert_one(dict(delivery))
    except DuplicateKeyError:
        return False
    return True


async def claim(raw: Any, *, exclude: Collection[str] = (), now: float | None = None) -> Delivery | None:
    from pymongo import ReturnDocument

    now = now or time.time()
    doc = await raw.notify_deliveries.find_one_and_update(
        {"state": "pending", "next_attempt_at": {"$lte": now}, "destination_id": {"$nin": list(exclude)}},
        {"$set": {"state": "sending", "lease_until": now + LEASE_S}, "$inc": {"attempts": 1}},
        sort=[("next_attempt_at", 1)],
        return_document=ReturnDocument.AFTER,
    )
    return Delivery.model_validate(doc) if doc else None


async def _change_claimed(raw: Any, delivery: Delivery, update: dict[str, Any]) -> bool:
    """Only while this claim still holds: a later attempt's result must not be overwritten."""
    mine = {
        "id": delivery.id,
        "tenant_id": delivery.tenant_id,
        "state": "sending",
        "attempts": delivery.attempts,
    }
    return bool((await raw.notify_deliveries.update_one(mine, update)).matched_count)


async def settle(raw: Any, delivery: Delivery, result: SendResult, *, now: float | None = None) -> str | None:
    """Store what happened; returns the new state, or None if the claim was lost."""
    now = now or time.time()
    error = {"code": result.code, "http_status": result.http_status} if result.code else None
    change: dict[str, Any] = {"last_error": error, "skipped_reason": None, "lease_until": None}
    attempts = delivery.attempts
    if result.outcome == "delivered":
        change |= {**ended("delivered"), "delivered_at": _iso(now)}
    elif result.outcome == "skipped":  # it should not be sent any more
        change |= {**ended("skipped"), "skipped_reason": result.code, "last_error": None}
    elif result.outcome == "broken":  # not this message's fault: it waits for the destination to be fixed
        change |= {"state": "pending", "next_attempt_at": now}
        attempts -= 1
    elif result.outcome == "retry" and attempts <= len(BACKOFF_S):
        wait = BACKOFF_S[attempts - 1] * random.uniform(1.0, 1.2)  # noqa: S311 - jitter
        change |= {"state": "pending", "next_attempt_at": now + max(wait, result.retry_after_s or 0)}
    else:
        change |= ended("dead")
    stored = await _change_claimed(raw, delivery, {"$set": {**change, "attempts": attempts}})
    return change["state"] if stored else None


async def defer(raw: Any, delivery: Delivery, until: float, reason: str) -> None:
    """Not sent for a reason of ours: wait, without counting the attempt."""
    change = {"state": "pending", "next_attempt_at": until, "skipped_reason": reason, "lease_until": None}
    await _change_claimed(raw, delivery, {"$set": {**change, "attempts": delivery.attempts - 1}})


async def skip(raw: Any, delivery: Delivery, reason: str) -> None:
    await _change_claimed(raw, delivery, {"$set": {**ended("skipped"), "skipped_reason": reason}})


async def recover_expired(raw: Any, *, now: float | None = None) -> int:
    """Deliveries whose worker died. Returns how many were moved."""
    lost = {"state": "sending", "lease_until": {"$lt": now or time.time()}}
    error = {"code": "lease_expired", "http_status": None}
    given_up = await raw.notify_deliveries.update_many(
        {**lost, "attempts": {"$gte": MAX_LOST_LEASES}}, {"$set": {**ended("dead"), "last_error": error}}
    )
    again = await raw.notify_deliveries.update_many(
        lost, {"$set": {"state": "pending", "lease_until": None, "last_error": error}}
    )
    return given_up.modified_count + again.modified_count


async def held_destinations(raw: Any) -> set[str]:
    """Broken or switched off: their deliveries are not claimed."""
    query = {"$or": [{"state": "broken"}, {"enabled": False}]}
    return {d["id"] for d in await raw.notify_destinations.find(query, {"_id": 0, "id": 1}).to_list(None)}


async def expire_held(raw: Any, *, now: float | None = None) -> int:
    """End what waits for nothing: a destination switched off, or broken for a week."""
    off = await raw.notify_destinations.find({"enabled": False}, {"_id": 0, "id": 1}).to_list(None)
    # A send in flight at switch-off, or a lost lease, leaves a row behind that skip_pending never saw.
    skipped = await raw.notify_deliveries.update_many(
        {"destination_id": {"$in": [d["id"] for d in off]}, "state": "pending"},
        {"$set": {**ended("skipped"), "skipped_reason": "destination_disabled"}},
    )
    query = {"state": "broken"}
    broken = [d["id"] for d in await raw.notify_destinations.find(query, {"_id": 0, "id": 1}).to_list(None)]
    old = {"destination_id": {"$in": broken}, "state": "pending",
           "created_at": {"$lt": _iso((now or time.time()) - _HELD_S)}}  # fmt: skip
    error = {"code": "expired_while_broken", "http_status": None}
    result = await raw.notify_deliveries.update_many(old, {"$set": {**ended("dead"), "last_error": error}})
    return skipped.modified_count + result.modified_count


async def sent_last_hour(raw: Any, delivery: Delivery) -> int:
    since = _iso(time.time() - 3600)
    mine = {"tenant_id": delivery.tenant_id, "destination_id": delivery.destination_id}
    return await raw.notify_deliveries.count_documents(
        {**mine, "state": "delivered", "delivered_at": {"$gte": since}}
    )


async def skip_pending(db: Any, destination_id: str, reason: str) -> int:
    result = await db.notify_deliveries.update_many(
        {"destination_id": destination_id, "state": "pending"},
        {"$set": {**ended("skipped"), "skipped_reason": reason}},
    )
    return result.modified_count


async def retry(db: Any, delivery_id: str) -> bool:
    """A person's retry of a dead delivery."""
    fresh = {"state": "pending", "attempts": 0, "next_attempt_at": time.time(), "expire_at": None}
    result = await db.notify_deliveries.update_one({"id": delivery_id, "state": "dead"}, {"$set": fresh})
    return bool(result.matched_count)
