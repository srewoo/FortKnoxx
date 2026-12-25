"""Claims one delivery, hands it to the sender of its kind, stores what happened."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any

from engines.api_testing.egress import TokenBucket
from services.notify import queue
from services.notify.config import secret_of
from services.notify.models import Delivery, Destination, DestinationKind, Sender, SendResult
from services.stored_secrets import UnreadableSecretError

logger = logging.getLogger(__name__)

SEND_TIMEOUT_S = 90.0
_CAP_WAIT_S = 600.0
# kind -> (sends per second, sends per hour), per destination
LIMITS: dict[DestinationKind, tuple[float, int]] = {
    DestinationKind.SLACK: (1.0, 200),
    DestinationKind.TEAMS: (1.0, 100),
    DestinationKind.EMAIL: (0.5, 100),
    DestinationKind.JIRA: (5.0, 500),
    DestinationKind.WEBHOOK: (5.0, 1000),
}


class Worker:
    def __init__(
        self, raw: Any, senders: dict[DestinationKind, Sender], *, timeout_s: float = SEND_TIMEOUT_S
    ) -> None:
        self.raw, self.senders, self.timeout_s = raw, senders, timeout_s
        self._busy: set[str] = set()  # destinations with a send in progress
        self._claiming = asyncio.Lock()
        self._buckets: dict[str, TokenBucket] = {}

    async def run_once(self, *, now: float | None = None) -> bool:
        """Handle one due delivery; False if there was none."""
        async with self._claiming:
            held = await queue.held_destinations(self.raw)
            delivery = await queue.claim(self.raw, exclude=held | self._busy, now=now)
            if delivery is None:
                return False
            self._busy.add(delivery.destination_id)
        try:
            await self._handle(delivery)
        finally:
            self._busy.discard(delivery.destination_id)
        return True

    async def _handle(self, delivery: Delivery) -> None:
        db = queue.tenant_database(self.raw, delivery.tenant_id)
        doc = await db.notify_destinations.find_one({"id": delivery.destination_id}, {"_id": 0})
        if not doc:
            await queue.skip(self.raw, delivery, "destination_gone")
            return
        destination = Destination.model_validate(doc)
        if await queue.sent_last_hour(self.raw, delivery) >= LIMITS[destination.kind][1]:
            await queue.defer(self.raw, delivery, time.time() + _CAP_WAIT_S, "rate_cap")
            return
        result = await self._send(delivery, destination, doc)
        state = await queue.settle(self.raw, delivery, result)
        if state is not None:
            await self._record(db, delivery, doc, result, state)

    async def _send(self, delivery: Delivery, destination: Destination, doc: dict) -> SendResult:
        sender = self.senders.get(destination.kind)
        if sender is None:
            return SendResult("dead", "no_sender")
        try:
            secret = secret_of(doc)
        except UnreadableSecretError:
            return SendResult("broken", "secret_unreadable")
        rate = LIMITS[destination.kind][0]
        await self._buckets.setdefault(destination.id, TokenBucket(rate, burst=1)).acquire()
        try:
            async with asyncio.timeout(self.timeout_s):
                return await sender.send(delivery, destination, secret)
        except TimeoutError:
            return SendResult("retry", "timeout")
        except Exception as exc:  # noqa: BLE001 - one bad send must not stop the others
            # The type only: a client library's message can quote a URL that is itself a credential.
            logger.error(
                "Sender %s failed for delivery %s: %s", destination.kind, delivery.id, type(exc).__name__
            )
            return SendResult("retry", "sender_error")

    async def _record(self, db: Any, delivery: Delivery, doc: dict, result: SendResult, state: str) -> None:
        """Health of the destination, as the settings page shows it."""
        if result.outcome == "skipped":  # says nothing about the destination
            return
        now = datetime.now(UTC).isoformat()
        error = {"code": result.code, "http_status": result.http_status, "at": now} if result.code else None
        change: dict[str, Any] = {"last_error": error}
        if result.outcome == "delivered":
            change["last_success_at"] = now
        elif result.outcome == "broken":
            change["state"] = "broken"
        # Not if an admin saved it meanwhile: an old attempt must not mark the new settings broken.
        unchanged = {"id": doc["id"], "updated_at": doc.get("updated_at")}
        await db.notify_destinations.update_one(unchanged, {"$set": change})
        if state == "dead" or result.outcome == "broken":
            logger.warning(
                "Notification delivery %s: state=%s code=%s destination=%s attempts=%d",
                delivery.id, state, result.code, delivery.destination_id, delivery.attempts,
            )  # fmt: skip
