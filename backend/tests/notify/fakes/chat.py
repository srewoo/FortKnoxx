"""Slack and Teams incoming webhooks as ASGI apps, from their documentation read 2026-12-25.

Slack: docs.slack.dev/messaging/sending-messages-using-incoming-webhooks and
docs.slack.dev/reference/block-kit/blocks/section-block. A post is a JSON body
with ``text`` (required) and ``blocks`` (50 at most, section text 3000); success
is 200 "ok"; errors are a plain-text word. The page does not say which status
each word comes with: the pairs used in the tests are assumptions.

Teams: learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook
(page dated 2026-10-28). Connector webhooks were retired in May 2026; a Workflows
webhook takes ``{"type": "message", "attachments": [Adaptive Card]}`` up to 28 KB.
The page names neither the success status (202 here) nor the one for a message
that is too large (413 here).
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

CARD = "application/vnd.microsoft.card.adaptive"
TEAMS_LIMIT = 28 * 1024


class _Hook:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.answer: tuple[int, str, dict[str, str]] | None = None  # overrides the reply

    @property
    def body(self) -> dict[str, Any]:
        return json.loads(self.requests[-1]["body"])

    async def __call__(self, scope: dict, receive: Callable[[], Awaitable[dict]], send: Callable) -> None:
        body, more = b"", True
        while more:
            message = await receive()
            body, more = body + message.get("body", b""), message.get("more_body", False)
        headers = {k.decode(): v.decode() for k, v in scope["headers"]}
        self.requests.append({"path": scope["path"], "headers": headers, "body": body})
        status, text, extra = self.answer or self.reply(body)
        sent = [(k.encode(), v.encode()) for k, v in extra.items()]
        await send({"type": "http.response.start", "status": status, "headers": sent})
        await send({"type": "http.response.body", "body": text.encode()})

    def reply(self, body: bytes) -> tuple[int, str, dict[str, str]]:
        raise NotImplementedError


class SlackHook(_Hook):
    def reply(self, body: bytes) -> tuple[int, str, dict[str, str]]:
        data = json.loads(body)
        if not data.get("text"):
            return 400, "no_text", {}
        blocks = data.get("blocks", [])
        texts = [b["text"] for b in blocks if b["type"] == "section"]
        if len(blocks) > 50 or any(not 1 <= len(t["text"]) <= 3000 for t in texts):
            return 400, "invalid_payload", {}
        return 200, "ok", {}


class TeamsHook(_Hook):
    def reply(self, body: bytes) -> tuple[int, str, dict[str, str]]:
        if len(body) > TEAMS_LIMIT:
            return 413, "", {}
        data = json.loads(body)
        card = data["attachments"][0]
        if (
            data["type"] != "message"
            or card["contentType"] != CARD
            or card["content"]["type"] != "AdaptiveCard"
        ):
            return 400, "", {}
        return 202, "", {}
