"""The "Send test" button: one fixed message, or for Jira a check that creates nothing."""

from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque
from typing import Any

from services.notify.config import secret_of
from services.notify.jira import client_for
from services.notify.jira.check import problems
from services.notify.jira.client import JiraError
from services.notify.models import Delivery, Destination, DestinationKind, Notification, SendResult
from services.notify.outbound import Outbound
from services.notify.senders import build_senders
from services.stored_secrets import UnreadableSecretError

PER_MINUTE = 6
# Per process: enough to stop a button or a script hammering one destination.
recent: dict[str, deque[float]] = defaultdict(deque)


class TooMany(RuntimeError):
    pass


def _count(destination_id: str) -> None:
    now = time.monotonic()
    calls = recent[destination_id]
    while calls and calls[0] <= now - 60:
        calls.popleft()
    if len(calls) >= PER_MINUTE:
        raise TooMany(f"At most {PER_MINUTE} tests a minute")
    calls.append(now)


def _answer(result: SendResult, found: list[str] | None = None) -> dict[str, Any]:
    return {
        "ok": result.outcome == "delivered" and not found,
        "code": result.code,
        "http_status": result.http_status,
        "problems": found or [],
    }


async def _jira(destination: Destination, secret: str, outbound: Outbound) -> dict[str, Any]:
    rules = [rule.jira for rule in destination.rules if rule.jira and rule.events]
    try:
        found = await problems(client_for(destination.config, secret, outbound), rules)
    except JiraError as exc:
        return _answer(exc.result)
    return _answer(SendResult("delivered"), found)


async def _message(destination: Destination, secret: str | None, outbound: Outbound) -> dict[str, Any]:
    test_id = str(uuid.uuid4())
    note = Notification(delivery_id=test_id, events=[], repository="", test=True)
    delivery = Delivery(
        id=test_id, tenant_id=destination.tenant_id, destination_id=destination.id, dedupe_key="test",
        payload=note.model_dump(mode="json"),
    )  # fmt: skip
    sender = build_senders(outbound)[destination.kind]
    return _answer(await sender.send(delivery, destination, secret))


async def probe(db: Any, doc: dict[str, Any], *, outbound: Outbound) -> dict[str, Any]:
    """A test that works also brings a broken destination back."""
    _count(doc["id"])
    destination = Destination.model_validate({**doc, "has_secret": bool(doc.get("secret"))})
    try:
        secret = secret_of(doc)
    except UnreadableSecretError:
        return _answer(SendResult("broken", "secret_unreadable"))
    if destination.kind is DestinationKind.JIRA:
        answer = await _jira(destination, secret or "", outbound)
    else:
        answer = await _message(destination, secret, outbound)
    if answer["ok"] and destination.state == "broken":
        await db.notify_destinations.update_one(
            {"id": doc["id"]}, {"$set": {"state": "ok", "last_error": None}}
        )
    return answer
