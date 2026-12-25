"""Unit 2: the existing /webhooks feature, hardened. It stays on and keeps its payload."""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from auth.models import UserRole
from auth.permissions import allowed
from auth.principal import Principal
from secrets_vault.encryption import EncryptionService
from services import stored_secrets
from services.notify.outbound import Outbound
from services.webhooks import dispatch_webhook_event, sign_payload
from tests.api.memdb import MemDB
from tests.api.tenancy_support import ADMIN_ENV, issue, tenancy_client, tenancy_db  # noqa: F401

SECRET = "made-up-signing-secret"  # noqa: S105
ADMIN = {"Authorization": f"Bearer {ADMIN_ENV}"}
# A public address written literally: the route's own check does not need DNS for it.
URL = "https://93.184.216.34/hook"


def test_secret_is_stored_sealed(client: TestClient, db: MemDB, lasting_key):
    resp = client.post("/api/webhooks", headers=ADMIN, json={"url": URL, "secret": SECRET})
    assert resp.status_code == 200
    stored = db.webhooks.docs[0]["secret"]
    assert SECRET not in stored and stored_secrets.unseal(stored) == SECRET
    assert SECRET not in client.get("/api/webhooks", headers=ADMIN).text


def test_secret_without_a_lasting_key_is_refused(client, db, monkeypatch):
    # The key is removed first: the service reads it when it is built.
    monkeypatch.delenv("ENCRYPTION_MASTER_KEY", raising=False)
    monkeypatch.setattr(stored_secrets.seal, "__defaults__", (EncryptionService(),))
    resp = client.post("/api/webhooks", headers=ADMIN, json={"url": URL, "secret": SECRET})
    assert resp.status_code == 409 and "ENCRYPTION_MASTER_KEY" in resp.json()["detail"]
    assert db.webhooks.docs == []


def test_unknown_event_names_are_refused(client, db):
    resp = client.post("/api/webhooks", headers=ADMIN, json={"url": URL, "events": ["scan.complete"]})
    assert resp.status_code == 422 and db.webhooks.docs == []


def test_a_lead_cannot_allow_a_private_address(client, db):
    lead = issue(db, "default", UserRole.SECURITY_LEAD)
    body = {"url": "http://10.0.0.5/hook", "allow_private": True}
    assert client.post("/api/webhooks", headers=lead, json=body).status_code == 403
    assert db.webhooks.docs == []
    assert client.post("/api/webhooks", headers=ADMIN, json=body).status_code == 200


@pytest.mark.parametrize("permission", ["webhook:manage"])
def test_agent_tokens_cannot_manage_webhooks(client, db, permission):
    assert not allowed(Principal(token_id="t", kind="mcp", role=UserRole.SECURITY_LEAD), permission)
    agent = issue(db, "default", UserRole.SECURITY_LEAD, kind="mcp")
    assert client.post("/api/webhooks", headers=agent, json={"url": URL}).status_code == 403


@pytest.mark.asyncio
async def test_plain_secrets_are_sealed_at_startup(lasting_key):
    db = MemDB()
    db.webhooks.docs.append({"_id": 1, "id": "h", "secret": SECRET})
    assert await stored_secrets.encrypt_plaintext_secrets(db) == 1
    assert stored_secrets.unseal(db.webhooks.docs[0]["secret"]) == SECRET
    assert await stored_secrets.encrypt_plaintext_secrets(db) == 0


def _hook(**extra):
    base = {"id": "h", "url": "https://hooks.example.com/x?key=in-the-url", "status": "active"}
    return {**base, "events": ["scan.completed"], **extra}


def _receiver(seen: list[httpx.Request], status: int = 200) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, headers={"location": "http://127.0.0.1/admin"})

    return httpx.MockTransport(handle)


@pytest.fixture
def no_dns(monkeypatch):
    monkeypatch.setattr("services.webhooks.validate_target_url", lambda url, **_: url)


@pytest.mark.asyncio
async def test_default_send_is_pinned_signed_and_never_logs_the_url(lasting_key, no_dns, caplog):
    caplog.set_level("DEBUG", logger="fortknoxx")
    caplog.set_level("INFO")
    db, seen = MemDB(), []
    db.webhooks.docs.append(_hook(secret=stored_secrets.seal(SECRET)))
    out = Outbound(resolver=lambda host, port: ["93.184.216.34"], inner=_receiver(seen))
    assert await dispatch_webhook_event(db, "scan.completed", {"scan_id": "s"}, outbound=out) == 1
    request = seen[0]
    assert request.url.host == "93.184.216.34" and request.headers["host"] == "hooks.example.com"
    assert request.extensions["sni_hostname"] == "hooks.example.com"
    assert request.headers["X-FortKnoxx-Signature-256"] == sign_payload(SECRET, request.content)
    assert json.loads(request.content)["data"] == {"scan_id": "s"}
    assert "in-the-url" not in caplog.text


@pytest.mark.parametrize("address", ["127.0.0.1", "::ffff:100.100.100.200", "100.64.0.1", "10.0.0.9"])
@pytest.mark.asyncio
async def test_default_send_blocks_internal_addresses(no_dns, address):
    db, seen = MemDB(), []
    db.webhooks.docs.append(_hook())
    out = Outbound(resolver=lambda host, port: [address], inner=_receiver(seen))
    assert await dispatch_webhook_event(db, "scan.completed", {}, outbound=out) == 0
    assert seen == []


@pytest.mark.asyncio
async def test_a_redirect_is_not_followed_and_not_counted(no_dns):
    db, seen = MemDB(), []
    db.webhooks.docs.append(_hook())
    out = Outbound(resolver=lambda host, port: ["93.184.216.34"], inner=_receiver(seen, 302))
    assert await dispatch_webhook_event(db, "scan.completed", {}, outbound=out) == 0
    assert len(seen) == 1


@pytest.mark.asyncio
async def test_a_secret_that_cannot_be_read_is_never_sent_unsigned(lasting_key, no_dns, caplog):
    other = EncryptionService(EncryptionService.generate_key())
    db, seen = MemDB(), []
    db.webhooks.docs.append(_hook(secret=stored_secrets.seal(SECRET, other)))
    out = Outbound(resolver=lambda host, port: ["93.184.216.34"], inner=_receiver(seen))
    assert await dispatch_webhook_event(db, "scan.completed", {}, outbound=out) == 0
    assert seen == [] and "ENCRYPTION_MASTER_KEY" in caplog.text
