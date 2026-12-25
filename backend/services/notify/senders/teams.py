"""Teams Workflows webhooks with an Adaptive Card 1.2 (learn.microsoft.com, read
2026-12-25; see tests/notify/fakes/chat.py).

``TextBlock`` renders Markdown, links included, so all text is in ``TextRun``s,
which do not (learn.microsoft.com/en-us/adaptive-cards/authoring-cards/text-features).
"""

from __future__ import annotations

import json
from typing import Any

from services.notify.models import Delivery, Destination, Notification, SendResult
from services.notify.outbound import Outbound
from services.notify.senders import text

_MAX_BYTES = 24 * 1024  # documented limit 28 KB; the rest is room for what Workflows adds


def _block(value: str) -> dict[str, Any]:
    return {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": value}]}


def _message(note: Notification, shown: int) -> bytes:
    parts = [text.title(note), "\n".join(text.summary(note))]
    parts += [text.finding(line) for line in note.findings[:shown]]
    parts.append(text.more(note, dropped=len(note.findings) - shown))
    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.2",
        "body": [_block(part) for part in parts if part],
    }
    if link := text.web_link(note):
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in FortKnoxx", "url": link}]
    attachment = {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}
    return json.dumps({"type": "message", "attachments": [attachment]}, ensure_ascii=False).encode()


def message(note: Notification) -> bytes:
    """With as many findings as fit; the others are counted."""
    for shown in range(len(note.findings), 0, -1):
        body = _message(note, shown)
        if len(body) <= _MAX_BYTES:
            return body
    return _message(note, 0)


class TeamsSender:
    def __init__(self, outbound: Outbound) -> None:
        self.outbound = outbound

    async def send(self, delivery: Delivery, destination: Destination, secret: str | None) -> SendResult:
        if not secret:
            return SendResult("broken", "no_secret")
        body = message(Notification.model_validate(delivery.payload))
        return await self.outbound.deliver("teams", secret, body, require_https=True)
