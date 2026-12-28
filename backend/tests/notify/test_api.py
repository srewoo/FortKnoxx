"""Unit 8 (backend): the routes, on the real app with issued tokens and two tenants."""

from __future__ import annotations

import httpx
import pytest

from api.routes import notifications
from auth.models import UserRole
from auth.route_policy import ROUTE_POLICY
from services import stored_secrets
from services.notify import probe
from tests.api.tenancy_support import issue, tenancy_client, tenancy_db  # noqa: F401 - fixtures
from tests.notify.fakes.chat import SlackHook
from tests.notify.fakes.jira import FakeJira
from tests.notify.support import HOOK, outbound

BASE = "/api/notifications/destinations"
SLACK = {"name": "team", "kind": "slack", "secret": HOOK, "rules": [{"events": ["scan.incomplete"]}]}
JIRA = {
    "name": "jira", "kind": "jira", "secret": "made-up-token",
    "config": {"flavour": "cloud", "api_base": "https://x.atlassian.net",
               "browse_url": "https://x.atlassian.net", "email": "bot@example.com"},
    "rules": [{"events": ["finding.new_high"], "jira": {"project_key": "SEC"}}],
}  # fmt: skip
MINE = [k for k in ROUTE_POLICY if "notifications" in k[1] or "ticket" in k[1]]


class Remote:
    """What is on the other side: a Slack hook and a Jira, behind the real guard."""

    def __init__(self) -> None:
        self.slack, self.jira = SlackHook(), FakeJira()

    async def __call__(self, scope, receive, send):
        app = self.jira if "/rest/api/" in scope["path"] else self.slack
        await app(scope, receive, send)


@pytest.fixture
def remote(client, monkeypatch, lasting_key):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")
    probe.recent.clear()
    far = Remote()
    client.app.dependency_overrides[notifications.get_outbound] = lambda: outbound(
        inner=httpx.ASGITransport(far)
    )
    yield far
    client.app.dependency_overrides.pop(notifications.get_outbound)


def _admin(db, tenant="acme"):
    return issue(db, tenant, UserRole.ADMIN)


def _make(client, headers, body=SLACK) -> dict:
    made = client.post(BASE, headers=headers, json=body)
    assert made.status_code == 201, made.text
    return made.json()


def _url(path: str) -> str:
    for name, value in (("scan_id", "scan-1"), ("finding_id", "vuln-1"), ("destination_id", "x"),
                        ("delivery_id", "x"), ("link_id", "x")):  # fmt: skip
        path = path.replace(f"{{{name}}}", value)
    return path


def test_every_route_is_gone_while_the_feature_is_off(client, db, monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    headers = _admin(db)
    assert len(MINE) == 11
    for method, path in MINE:
        response = client.request(method, _url(path), headers=headers, json={})
        assert response.status_code == 404, (method, path, response.status_code)


def test_create_and_list_never_show_the_secret(client, db, remote):
    headers = _admin(db)
    made = _make(client, headers)
    assert made["has_secret"] and made["config"] == {"url_host": "hooks.slack.com"}
    listed = client.get(BASE, headers=headers)
    assert "MADEUPSECRETPART" not in listed.text and 'secret":' not in listed.text.replace("has_secret", "")
    body = listed.json()
    assert [d["id"] for d in body["data"]] == [made["id"]] and body["data"][0]["dead_count"] == 0
    assert body["meta"]["worker_running"] is False and body["meta"]["public_url_set"] is False
    assert "finding.new_high" in body["meta"]["events_available"]
    assert "approval.requested" not in body["meta"]["events_available"]
    # Each of these has a producer (services/review_events.py), so a rule can name it.
    emitted = {"dismissal.review_requested", "dismissal.decided", "approval.granted", "approval.revoked"}
    assert emitted <= set(body["meta"]["events_available"])


def test_a_rejected_request_does_not_echo_the_secret(client, db, remote):
    for body in ({**SLACK, "name": ""}, {**SLACK, "extra": 1}, {"kind": "slack", "secret": HOOK}):
        response = client.post(BASE, headers=_admin(db), json=body)
        assert response.status_code == 422 and "MADEUPSECRETPART" not in response.text


def test_only_an_admin_changes_destinations(client, db, remote):
    made = _make(client, _admin(db))
    lead, dev = (
        issue(db, "acme", UserRole.SECURITY_LEAD),
        issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"]),
    )
    agent = issue(db, "acme", UserRole.SECURITY_LEAD, kind="mcp")
    assert client.get(BASE, headers=lead).status_code == 200
    assert client.get(BASE, headers=dev).status_code == 403
    for headers in (lead, dev, agent):
        assert client.post(BASE, headers=headers, json=SLACK).status_code == 403
        assert client.put(f"{BASE}/{made['id']}", headers=headers, json=SLACK).status_code == 403
        assert client.delete(f"{BASE}/{made['id']}", headers=headers).status_code == 403
        assert client.post(f"{BASE}/{made['id']}/test", headers=headers).status_code == 403


def test_refusals_are_400_404_and_409(client, db, remote, monkeypatch):
    headers = _admin(db)
    bad = client.post(BASE, headers=headers, json={**SLACK, "secret": "https://evil.example.com/x"})
    assert bad.status_code == 400 and "hooks.slack.com" in bad.json()["detail"]
    made = _make(client, headers)
    assert client.put(f"{BASE}/nope", headers=headers, json=SLACK).status_code == 404
    other = _admin(db, "globex")
    for method in ("put", "delete"):
        kwargs = {"json": SLACK} if method == "put" else {}
        assert getattr(client, method)(f"{BASE}/{made['id']}", headers=other, **kwargs).status_code == 404
    assert client.post(f"{BASE}/{made['id']}/test", headers=other).status_code == 404
    assert client.get(BASE, headers=other).json()["data"] == []
    from secrets_vault.encryption import EncryptionService

    monkeypatch.delenv("ENCRYPTION_MASTER_KEY", raising=False)
    monkeypatch.setattr(stored_secrets.seal, "__defaults__", (EncryptionService(),))
    assert client.post(BASE, headers=headers, json=SLACK).status_code == 409


def test_update_and_delete(client, db, remote):
    headers = _admin(db)
    made = _make(client, headers)
    renamed = client.put(
        f"{BASE}/{made['id']}", headers=headers, json={**SLACK, "name": "n2", "secret": None}
    )
    assert renamed.status_code == 200 and renamed.json()["name"] == "n2"
    db.notify_deliveries.docs.append(_delivery(made["id"], "d1", state="pending"))
    assert client.delete(f"{BASE}/{made['id']}", headers=headers).status_code == 204
    assert db.notify_deliveries.docs[0]["state"] == "skipped"


def test_send_test_says_what_happened_and_is_limited(client, db, remote):
    headers = _admin(db)
    made = _make(client, headers)
    ok = client.post(f"{BASE}/{made['id']}/test", headers=headers).json()
    assert ok == {"ok": True, "code": "", "http_status": 200, "problems": []}
    assert b"test message" in remote.slack.requests[0]["body"].lower()
    remote.slack.answer = (404, "no_service", {})
    failed = client.post(f"{BASE}/{made['id']}/test", headers=headers).json()
    assert failed["ok"] is False and failed["code"] == "no_service"
    for _ in range(4):
        client.post(f"{BASE}/{made['id']}/test", headers=headers)
    assert client.post(f"{BASE}/{made['id']}/test", headers=headers).status_code == 429


def test_testing_jira_lists_problems_and_creates_nothing(client, db, remote):
    headers = _admin(db)
    made = _make(client, headers, JIRA)
    assert client.post(f"{BASE}/{made['id']}/test", headers=headers).json()["ok"] is True
    remote.jira.projects.clear()
    answer = client.post(f"{BASE}/{made['id']}/test", headers=headers).json()
    assert answer["ok"] is False and "SEC" in answer["problems"][0]
    assert remote.jira.calls("POST", "issue") == []


def _delivery(destination_id: str, delivery_id: str, *, state="dead", tenant="acme", repo="repo-1", at="01"):
    return {"id": delivery_id, "tenant_id": tenant, "destination_id": destination_id, "repo_id": repo,
            "scan_id": "scan-1", "op": "message", "events": ["scan.incomplete"], "state": state,
            "attempts": 7, "dedupe_key": delivery_id, "payload": {"private": "PAYLOAD"},
            "next_attempt_at": 0.0, "last_error": {"code": "http_500", "http_status": 500},
            "skipped_reason": "over_cap" if state == "skipped" else None,
            "created_at": f"2026-12-{at}T00:00:00+00:00", "delivered_at": None}  # fmt: skip


def test_delivery_log_pages_and_retries(client, db, remote):
    headers = _admin(db)
    made = _make(client, headers)
    rows = [_delivery(made["id"], f"d{n}", at=f"0{n}") for n in range(1, 4)]
    db.notify_deliveries.docs += [*rows, _delivery("z", "other", tenant="globex")]
    url = "/api/notifications/deliveries"
    first = client.get(f"{url}?limit=2", headers=headers)
    assert [d["id"] for d in first.json()["data"]] == ["d3", "d2"] and "PAYLOAD" not in first.text
    cursor = first.json()["meta"]["next_cursor"]
    rest = client.get(f"{url}?limit=2&cursor={cursor}", headers=headers).json()
    assert [d["id"] for d in rest["data"]] == ["d1"] and rest["meta"]["next_cursor"] is None
    assert client.get(f"{url}?state=pending", headers=headers).json()["data"] == []
    assert client.get(f"{url}?cursor=%%%", headers=headers).status_code == 400
    assert client.get(f"{url}?limit=101", headers=headers).status_code == 422
    assert client.post(f"{url}/other/retry", headers=headers).status_code == 404
    assert client.post(f"{url}/d1/retry", headers=headers).status_code == 202
    assert client.post(f"{url}/d1/retry", headers=headers).status_code == 409
    db.notify_deliveries.docs[1]["destination_id"] = "deleted"
    assert client.post(f"{url}/d2/retry", headers=headers).status_code == 409


def test_scan_notification_summary(client, db, remote):
    headers = _admin(db)
    states = ["delivered", "pending", "sending", "dead", "skipped", "skipped"]
    db.notify_deliveries.docs += [_delivery("x", f"d{n}", state=s) for n, s in enumerate(states)]
    body = client.get("/api/scans/detail/scan-1/notifications", headers=headers).json()
    assert body == {"accepted": 1, "pending": 2, "dead": 1, "skipped": [{"reason": "over_cap", "count": 2}],
                    "processed_at": None, "error": None}  # fmt: skip
    db.scans.docs[0].update(notified_at="2026-12-02", notify_error="could_not_process")
    body = client.get("/api/scans/detail/scan-1/notifications", headers=headers).json()
    assert body["error"] == "could_not_process"


TICKET = "/api/findings/vuln-1/ticket"
TICKETS = "/api/scans/detail/scan-1/tickets"


def test_create_ticket_queues_once(client, db, remote):
    _make(client, _admin(db), JIRA)
    dev = issue(db, "acme", UserRole.DEVELOPER, repos=["repo-1"])
    first = client.post(TICKET, headers=dev, json={})
    assert first.status_code == 202, first.text
    again = client.post(TICKET, headers=dev, json={})
    assert again.status_code == 202 and again.json() == first.json()
    (row,) = db.notify_deliveries.docs
    assert row["op"] == "jira_upsert" and row["payload"]["manual"] is True
    view = client.get(TICKETS, headers=dev).json()
    assert view["meta"]["queued"] == ["vuln-1"] and view["data"] == {}
    assert view["meta"]["can_create"] is True and view["meta"]["destinations"][0]["project_key"] == "SEC"


def _link(destination_id: str, **extra):
    base = {"id": "l1", "tenant_id": "acme", "destination_id": destination_id, "repo_id": "repo-1",
            "group_key": "g", "keys": [], "members": [], "project_key": "SEC", "state": "open",
            "issue_key": "SEC-9", "url": "https://x.atlassian.net/browse/SEC-9", "status_name": "Done",
            "status_category": "done", "resolution": "Done", "synced_at": "2026-12-03", "sync_error": None}  # fmt: skip
    return {**base, **extra}


def test_linked_tickets_are_shown_and_unlinking_leaves_a_tombstone(client, db, remote):
    from services.notify.identity import keys_of

    headers = _admin(db)
    made = _make(client, headers, JIRA)
    keys = list(keys_of(db.vulnerabilities.docs[0], "repository"))
    member = {"key": keys[0], "aliases": keys, "presence": "present", "severity": "high"}
    db.ticket_links.docs.append(_link(made["id"], keys=keys, members=[member]))
    existing = client.post(TICKET, headers=headers, json={})
    assert existing.status_code == 200 and existing.json()["link"]["issue_key"] == "SEC-9"
    (ticket,) = client.get(TICKETS, headers=headers).json()["data"]["vuln-1"]
    assert ticket["still_detected"] is True and ticket["destination_name"] == "jira"
    auditor = issue(db, "acme", UserRole.AUDITOR, repos=["repo-1"])
    assert client.get(TICKETS, headers=auditor).json()["meta"]["can_create"] is False
    assert client.delete(f"{TICKET}/l1", headers=auditor).status_code == 403
    assert client.delete(f"{TICKET}/nope", headers=headers).status_code == 404
    assert client.delete("/api/findings/vuln-2/ticket/l1", headers=headers).status_code == 404
    assert client.delete(f"{TICKET}/l1", headers=headers).status_code == 204
    assert db.ticket_links.docs[0]["state"] == "unlinked"
    assert client.get(TICKETS, headers=headers).json()["data"] == {}


def test_ticket_refusals(client, db, remote):
    headers = _admin(db)
    none = client.post(TICKET, headers=headers, json={})
    assert none.status_code == 409 and "Jira rule" in none.json()["detail"]["message"]
    first = _make(client, headers, JIRA)
    _make(client, headers, {**JIRA, "name": "second"})
    pick = client.post(TICKET, headers=headers, json={})
    assert pick.status_code == 409 and len(pick.json()["detail"]["destinations"]) == 2
    assert client.post(TICKET, headers=headers, json={"destination_id": "nope"}).status_code == 409
    assert client.post(TICKET, headers=headers, json={"destination_id": first["id"]}).status_code == 202
    assert client.post(TICKET, headers=headers, json={"project": "X"}).status_code == 422
    db.vulnerabilities.docs[0]["triage_status"] = "false_positive"
    assert client.post(TICKET, headers=headers, json={}).status_code == 409
    db.vulnerabilities.docs[0].pop("triage_status")
    db.scans.docs[0]["execution"] = "runner"
    runner = client.post(TICKET, headers=headers, json={"destination_id": first["id"]})
    assert runner.status_code == 409 and "runner" in runner.json()["detail"]["message"]


def test_tickets_stay_inside_the_tenant_and_repository(client, db, remote):
    _make(client, _admin(db), JIRA)
    outsider = issue(db, "acme", UserRole.DEVELOPER, repos=["repo-2"])
    assert client.post(TICKET, headers=outsider, json={}).status_code == 403
    assert client.get(TICKETS, headers=outsider).status_code == 403
    assert client.post(TICKET, headers=_admin(db, "globex"), json={}).status_code == 404
    agent = issue(db, "acme", UserRole.SECURITY_LEAD, kind="mcp")
    assert client.post(TICKET, headers=agent, json={}).status_code == 403
    assert db.notify_deliveries.docs == []
