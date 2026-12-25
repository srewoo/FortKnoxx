"""Unit 5: each sender, through the real address guard, to an in-process receiver."""

from __future__ import annotations

import hashlib
import hmac
import json
from email import message_from_bytes, policy

import httpx
import pytest

from services.notify.models import (
    Delivery,
    Destination,
    DestinationKind,
    Event,
    EventName,
    GateSummary,
    Notification,
)
from services.notify.outbound import Outbound
from services.notify.senders import build_senders
from services.notify.senders.email import EmailSender
from tests.notify.fakes.chat import SlackHook, TeamsHook
from tests.notify.fakes.smtp import HOSTNAME, FakeSMTP

PUBLIC = "93.184.216.34"
SLACK_URL = "https://hooks.slack.com/services/" + "T000/B000/MADEUPSECRETPART"
TEAMS_URL = "https://prod-00.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=MADEUP"
HOSTILE = "<!channel> [click](https://evil.example) {{DATE(2017-02-14T06:00:00Z)}} *x* & more"


def _out(app) -> Outbound:
    return Outbound(resolver=lambda h, p: [PUBLIC], inner=httpx.ASGITransport(app))


def _note(**extra) -> Notification:
    base = {
        "delivery_id": "d-1",
        "events": [EventName.FINDING_NEW_HIGH, EventName.SCAN_INCOMPLETE],
        "repository": "shop <!here>",
        "scan_id": "s-1",
        "status": "partial",
        "counts": {"critical": 1, "high": 2, "held_for_review": 3, "not_run_scanners": ["semgrep"]},
        "findings": [{"severity": "critical", "title": HOSTILE, "location": "app/<x>.py:4", "rule": "r1"}],
        "more_count": 2,
        "link": "https://fk.example.com/scans/s-1",
    }
    return Notification.model_validate({**base, **extra})


def _delivery(note: Notification) -> Delivery:
    return Delivery(id=note.delivery_id, tenant_id="default", destination_id="dest", dedupe_key="k",
                    events=[str(e) for e in note.events], payload=note.model_dump(mode="json"))  # fmt: skip


def _dest(kind: str, **config) -> Destination:
    return Destination(id="dest", tenant_id="default", name="n", kind=kind, config=config)


async def _send(app, kind: str, secret: str | None, note: Notification | None = None, **config):
    sender = build_senders(_out(app))[DestinationKind(kind)]
    return await sender.send(_delivery(note or _note()), _dest(kind, **config), secret)


def test_every_kind_but_jira_has_a_sender():
    assert set(build_senders(Outbound())) == set(DestinationKind) - {DestinationKind.JIRA}


@pytest.mark.asyncio
async def test_slack_finding_text_is_inert():
    hook = SlackHook()
    result = await _send(hook, "slack", SLACK_URL)
    assert (result.outcome, result.code) == ("delivered", "")
    body = hook.body
    assert "<!here>" not in body["text"] and "&lt;!here&gt;" in body["text"]
    marked_up = [b["text"] for b in body["blocks"] if b["text"]["type"] == "mrkdwn"]
    assert [t["text"] for t in marked_up] == ["<https://fk.example.com/scans/s-1|Open in FortKnoxx>"]
    plain = "\n".join(b["text"]["text"] for b in body["blocks"] if b["text"]["type"] == "plain_text")
    assert "<!channel>" in plain and "https://evil" not in plain  # literal, and no live address
    for said in ("did not run", "semgrep", "held for review: 3", "2 more", "Critical: 1"):
        assert said in plain
    everything = json.dumps(body).lower()
    assert "passed" not in everything and "clean" not in everything


@pytest.mark.asyncio
async def test_slack_gate_failure_and_no_zero_counts():
    hook = SlackHook()
    note = _note(events=[EventName.GATE_FAILED], findings=[], more_count=0, counts={}, status="completed",
                 gate=GateSummary(passed=False, breach_count=4, reason_codes=["severity_breach"]).model_dump(),
                 link=None)  # fmt: skip
    await _send(hook, "slack", SLACK_URL, note)
    text = json.dumps(hook.body)
    assert "Release gate failed" in text and "4" in text
    assert "Critical: 0" not in text and "Open in FortKnoxx" not in text


@pytest.mark.parametrize(
    "status,word,outcome,code",
    [
        (410, "channel_is_archived", "broken", "channel_is_archived"),
        (404, "no_service", "broken", "no_service"),
        (403, "action_prohibited", "broken", "action_prohibited"),
        (400, "invalid_payload", "dead", "invalid_payload"),
        (400, "<html>internal secret</html>", "dead", "http_400"),
        (500, "rollup_error", "retry", "http_500"),
    ],
)
@pytest.mark.asyncio
async def test_slack_errors_use_known_words_only(status, word, outcome, code):
    hook = SlackHook()
    hook.answer = (status, word, {})
    result = await _send(hook, "slack", SLACK_URL)
    assert (result.outcome, result.code, result.http_status) == (outcome, code, status)


@pytest.mark.asyncio
async def test_slack_rate_limit_keeps_retry_after():
    hook = SlackHook()
    hook.answer = (429, "rate_limited", {"Retry-After": "30"})
    result = await _send(hook, "slack", SLACK_URL)
    assert (result.outcome, result.retry_after_s) == ("retry", 30.0)


@pytest.mark.parametrize("secret", [None, "https://evil.example.com/x", "http://hooks.slack.com/x"])
@pytest.mark.asyncio
async def test_slack_refuses_a_missing_or_foreign_url(secret):
    hook = SlackHook()
    result = await _send(hook, "slack", secret)
    assert result.outcome == "broken" and hook.requests == []


@pytest.mark.asyncio
async def test_teams_card_holds_text_only_in_text_runs():
    hook = TeamsHook()
    result = await _send(hook, "teams", TEAMS_URL)
    assert result.outcome == "delivered"
    card = hook.body["attachments"][0]["content"]
    assert card["version"] == "1.2"
    assert {block["type"] for block in card["body"]} == {"RichTextBlock"}  # TextBlock renders Markdown
    runs = [run for block in card["body"] for run in block["inlines"]]
    assert {run["type"] for run in runs} == {"TextRun"}
    text = "\n".join(run["text"] for run in runs)
    assert HOSTILE in text and "did not run" in text
    assert card["actions"] == [
        {"type": "Action.OpenUrl", "title": "Open in FortKnoxx", "url": "https://fk.example.com/scans/s-1"}
    ]


@pytest.mark.asyncio
async def test_teams_message_is_trimmed_under_the_limit():
    hook = TeamsHook()
    big = [{"severity": "high", "title": "\u2603" * 2000, "location": "\u2603" * 2000, "rule": "r"}] * 10
    result = await _send(hook, "teams", TEAMS_URL, _note(findings=big, more_count=0))
    assert result.outcome == "delivered" and len(hook.requests[0]["body"]) <= 24 * 1024
    shown = json.dumps(hook.body).count("[high]")
    assert shown < 10 and f"{10 - shown} more" in json.dumps(hook.body)


@pytest.mark.asyncio
async def test_webhook_is_signed_over_the_raw_body_and_stable_on_retry():
    hook = SlackHook()  # records any request
    hook.answer = (200, "", {})
    note = _note(events=[EventName.SCAN_INCOMPLETE])
    secret = "made-up-signing-secret"
    for _ in range(2):
        result = await _send(hook, "webhook", secret, note, url="https://siem.example.com/in")
    assert result.outcome == "delivered"
    first, second = (json.loads(r["body"]) for r in hook.requests)
    assert first["id"] == second["id"] == "d-1"
    assert first["event"] == "scan.incomplete" and first["timestamp"]
    assert first["data"]["findings"][0]["title"] == HOSTILE
    raw, headers = hook.requests[0]["body"], hook.requests[0]["headers"]
    expected = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    assert headers["x-fortknoxx-signature-256"] == f"sha256={expected}"
    assert headers["x-fortknoxx-event"] == "scan.incomplete"


@pytest.mark.asyncio
async def test_webhook_is_never_sent_unsigned():
    hook = SlackHook()
    result = await _send(hook, "webhook", None, url="https://siem.example.com/in")
    assert (result.outcome, result.code) == ("broken", "no_secret") and hook.requests == []


@pytest.mark.asyncio
async def test_email_is_plain_text_with_a_fixed_subject():
    with FakeSMTP() as fake:
        sender = EmailSender(lambda h, p: [PUBLIC], context=fake.client_context, dial=fake.dial)
        config = {"host": HOSTNAME, "port": 587, "security": "starttls", "username": "bot",
                  "from_addr": "fk@example.com", "to": ["a@example.com"]}  # fmt: skip
        note = _note(repository="shop\r\nBcc: x@evil.example")
        result = await sender.send(_delivery(note), _dest("email", **config), "made-up-password")
    assert result.outcome == "delivered"
    message = message_from_bytes(fake.messages[0], policy=policy.default)
    assert message["Bcc"] is None and message["To"] == "a@example.com"
    assert message["Subject"].startswith("FortKnoxx: New critical or high findings")
    assert message.get_content_type() == "text/plain"
    body = message.get_content()
    assert "did not run" in body and "https://fk.example.com/scans/s-1" in body
    assert "https://evil.example" not in body


def test_event_model_is_unchanged_for_callers():
    assert Event(name=EventName.GATE_FAILED, source="scan:1", repo_id="r").occurred_at is None
