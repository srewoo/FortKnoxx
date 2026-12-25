"""A signed JSON post for a program to read: ``{id, event, timestamp, data}``.

The signature covers the raw body, so ``timestamp`` and ``id`` are covered too.
``id`` is the same on every retry: a receiver drops repeats by it. ``data`` holds
finding text as written (cut and masked); the receiver escapes it.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from services.notify.models import Delivery, Destination, Notification, SendResult
from services.notify.outbound import Outbound
from services.webhooks import sign_payload


class WebhookSender:
    def __init__(self, outbound: Outbound) -> None:
        self.outbound = outbound

    async def send(self, delivery: Delivery, destination: Destination, secret: str | None) -> SendResult:
        if not secret:  # never unsigned
            return SendResult("broken", "no_secret")
        note = Notification.model_validate(delivery.payload)
        event = "test" if note.test else str(note.events[0])
        envelope = {
            "id": delivery.id,
            "event": event,
            "timestamp": datetime.now(UTC).isoformat(),
            "data": note.model_dump(mode="json", exclude={"delivery_id", "events"}),
        }
        body = json.dumps(envelope).encode()
        headers = {"X-FortKnoxx-Event": event, "X-FortKnoxx-Signature-256": sign_payload(secret, body)}
        return await self.outbound.deliver("webhook", destination.config["url"], body, headers)
