"""Dismissal requests, their decisions and live-test approvals are announced (ADR-031)."""

from __future__ import annotations

import pytest

from auth.models import UserRole
from services import review_events
from services.notify.models import EventName, Notification
from services.notify.senders import text
from tests.api.dismissal_support import developer, dismiss, lead, review
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures


@pytest.fixture
def told(monkeypatch):
    events = []

    async def emit(db, event):
        events.append(event)
        return 1

    monkeypatch.setattr(review_events, "emit", emit)
    return events


def test_a_request_that_waits_is_announced_once_with_its_finding(client, db, told):
    record = dismiss(client, developer(db)).json()["dismissal"]
    assert [(e.name, e.source, e.repo_id) for e in told] == [
        (EventName.DISMISSAL_REVIEW, f"dismissal:{record['id']}", "repo-1")
    ]
    assert [f["id"] for f in told[0].findings] == ["vuln-1"] and told[0].scan_id == "scan-1"


def test_a_dismissal_that_needs_no_second_person_is_not_announced(client, db, told):
    assert dismiss(client, lead(db)).json()["dismissal"]["state"] == "approved"
    assert told == []


@pytest.mark.parametrize(("decision", "extra"), [("approve", {}), ("reject", {"reason": "It is reachable"})])
def test_a_decision_is_announced_with_its_outcome(client, db, told, decision, extra):
    record = dismiss(client, developer(db)).json()["dismissal"]
    assert review(client, lead(db), record["id"], decision, **extra).status_code == 200
    decided = told[-1]
    assert (decided.name, decided.source) == (
        EventName.DISMISSAL_DECIDED,
        f"dismissal:{record['id']}:decided",
    )
    assert decided.status == {"approve": "approved", "reject": "rejected"}[decision]


def test_a_refused_decision_is_not_announced(client, db, told):
    asker = developer(db)
    record = dismiss(client, asker).json()["dismissal"]
    assert review(client, asker, record["id"], "approve").status_code == 403
    assert [e.name for e in told] == [EventName.DISMISSAL_REVIEW]


def test_a_notification_that_cannot_be_queued_does_not_fail_the_request(client, db, monkeypatch):
    async def broken(db, event):
        raise TypeError("not a tenant database")

    monkeypatch.setattr(review_events, "emit", broken)
    assert dismiss(client, developer(db)).json()["dismissal"]["state"] == "pending"


def test_an_approval_and_its_withdrawal_are_announced(client, db, told):
    token = issue(db, "acme", UserRole.SECURITY_LEAD)
    body = {"repo_id": "repo-1", "environment": "production", "reason": "release check of the live app",
            "actions": ["dast"]}  # fmt: skip
    made = client.post("/api/approvals", headers=token, json=body)
    assert made.status_code == 201, made.text
    approval = made.json()
    assert client.post(f"/api/approvals/{approval['id']}/revoke", headers=token).json()["changed"] is True
    assert client.post(f"/api/approvals/{approval['id']}/revoke", headers=token).json()["changed"] is False
    assert [(e.name, e.source, e.repo_id, e.status) for e in told] == [
        (EventName.APPROVAL_GRANTED, f"approval:{approval['id']}", "repo-1", "production"),
        (EventName.APPROVAL_REVOKED, f"approval:{approval['id']}:revoked", "repo-1", "production"),
    ]


@pytest.mark.parametrize(
    ("event", "status", "words"),
    [
        (EventName.DISMISSAL_DECIDED, "rejected", "Decision: rejected"),
        (EventName.APPROVAL_GRANTED, "production", "Environment: production"),
        (EventName.APPROVAL_REVOKED, "staging", "Environment: staging"),
    ],
)
def test_the_message_says_what_was_decided(event, status, words):
    note = Notification(delivery_id="d", events=[event], repository="shop", status=status)
    assert text.title(note).endswith("in shop") and words in text.summary(note)
