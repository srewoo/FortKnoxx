"""Slack incoming webhooks (docs.slack.dev, read 2026-12-25; see tests/notify/fakes/chat.py).

Finding text goes only into ``plain_text`` blocks, so ``<!channel>`` and links
stay characters. The top-level ``text`` is read as markup and is escaped.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from services.notify.kinds import SLACK_HOSTS
from services.notify.models import Delivery, Destination, Notification, SendResult
from services.notify.outbound import Outbound
from services.notify.senders import text

_SECTION_MAX = 3000
# The documented error words that mean the hook is gone or barred, and those that mean our message was.
_HOOK_GONE = frozenset({
    "action_prohibited", "channel_is_archived", "channel_not_found", "invalid_token", "no_active_hooks",
    "no_service", "no_service_id", "no_team", "posting_to_general_channel_denied", "team_disabled",
    "user_not_found",
})  # fmt: skip
_BAD_MESSAGE = frozenset({"invalid_payload", "no_text", "too_many_attachments"})


def _escape(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _section(value: str, kind: str = "plain_text") -> dict[str, Any]:
    return {"type": "section", "text": {"type": kind, "text": value[:_SECTION_MAX]}}


def message(note: Notification) -> dict[str, Any]:
    parts = [text.title(note), "\n".join(text.summary(note))]
    parts += [text.finding(line) for line in note.findings]
    parts.append(text.more(note))
    blocks = [_section(text.inert_links(part)) for part in parts if part]
    if link := text.web_link(note):  # ours, from FORTKNOXX_PUBLIC_URL
        safe = _escape(link).replace("|", "%7C")
        blocks.append(_section(f"<{safe}|Open in FortKnoxx>", "mrkdwn"))
    return {"text": _escape(text.inert_links(text.title(note)))[:_SECTION_MAX], "blocks": blocks}


def _is_slack(url: str) -> bool:
    try:
        parts = urlsplit(url)
        return parts.scheme == "https" and (parts.hostname or "") in SLACK_HOSTS
    except ValueError:
        return False


def _with_word(result: SendResult, body: bytes) -> SendResult:
    word = body[:64].decode("ascii", "replace").strip()
    if result.outcome == "delivered" or word not in _HOOK_GONE | _BAD_MESSAGE:
        return result
    return SendResult(
        "broken" if word in _HOOK_GONE else "dead", word, result.http_status, result.retry_after_s
    )


class SlackSender:
    def __init__(self, outbound: Outbound) -> None:
        self.outbound = outbound

    async def send(self, delivery: Delivery, destination: Destination, secret: str | None) -> SendResult:
        if not secret:
            return SendResult("broken", "no_secret")
        if not _is_slack(secret):
            return SendResult("broken", "not_a_slack_address")
        body = json.dumps(message(Notification.model_validate(delivery.payload))).encode()
        result, answer = await self.outbound.post("slack", secret, body, require_https=True)
        return _with_word(result, answer)
