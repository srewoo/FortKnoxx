"""One process dispatches: it holds a lease document, so sends, rate limits and the
reconciler never race. The document also keeps this installation's random id."""

from __future__ import annotations

import secrets
import time
from typing import Any

STALE_S = 60
_ID = "dispatcher"


async def acquire(raw: Any, owner: str, *, now: float | None = None) -> bool:
    """Take or renew the lease; False while another process holds it."""
    from pymongo import ReturnDocument
    from pymongo.errors import DuplicateKeyError

    now = now or time.time()
    free = {"_id": _ID, "$or": [{"owner": owner}, {"heartbeat": {"$lt": now - STALE_S}}]}
    update = {
        "$set": {"owner": owner, "heartbeat": now},
        "$setOnInsert": {"install_id": secrets.token_hex(16)},
    }
    try:
        doc = await raw.notify_lease.find_one_and_update(
            free, update, upsert=True, return_document=ReturnDocument.AFTER
        )
    except DuplicateKeyError:  # the document exists and somebody else holds it
        return False
    return doc is not None


async def release(raw: Any, owner: str) -> None:
    await raw.notify_lease.update_one({"_id": _ID, "owner": owner}, {"$set": {"heartbeat": 0}})


async def worker_running(raw: Any, *, now: float | None = None) -> bool:
    doc = await raw.notify_lease.find_one({"_id": _ID})
    return bool(doc) and doc["heartbeat"] > (now or time.time()) - STALE_S


async def install_id(raw: Any) -> str:
    """Set when the first dispatcher started; raises before that."""
    doc = await raw.notify_lease.find_one({"_id": _ID})
    if not doc:
        raise RuntimeError("no notification dispatcher has run yet, so there is no installation id")
    return doc["install_id"]
