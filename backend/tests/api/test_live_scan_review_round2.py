"""Second review round of the live-scan target rules (ADR-021)."""

from __future__ import annotations

import socket

import httpx
import pytest

from api.routes import ingest
from auth.models import UserRole
from services import live_jobs, live_policy, webhooks
from services.target_guard import TargetGuardError, validate_target_url
from tests.api.live_target_support import (  # noqa: F401 - fixtures
    PUBLIC,
    closed_wire,
    prove,
    register,
    token,
)
from tests.api.tenancy_support import tenancy_client, tenancy_db  # noqa: F401 - fixtures

SCANS = "/api/scans/repo-1"
MAPPED = "https://[::ffff:93.184.216.34]"
MAPPED_HOST = "93.184.216.34"


def _production_elsewhere(db, url: str = PUBLIC):
    register(db, url, repo=1, target_environment="production")


def _put(client, db, url, **token_fields):
    return client.put("/api/repositories/repo-1/dast-target",
                      headers=token(db, UserRole.DEVELOPER, **token_fields),
                      json={"target_url": url, "environment": "staging"})  # fmt: skip


# --- one server, however its address is written ------------------------------


@pytest.mark.parametrize("url", [MAPPED, "https://[::ffff:5db8:d822]:8443"])
@pytest.mark.parametrize("fields", [{}, {"kind": "mcp"}])
def test_should_treat_an_ipv6_form_of_a_production_server_as_production(client, db, wire, url, fields):
    _production_elsewhere(db)

    answer = _put(client, db, url, **fields)

    assert answer.status_code == 403, answer.text


def test_should_not_let_a_nat64_form_of_a_production_server_be_registered(client, db, wire):
    _production_elsewhere(db)
    register(db, PUBLIC, allow_private_dast=True)

    answer = _put(client, db, "https://[64:ff9b::5db8:d822]")

    assert answer.status_code == 403, answer.text


def test_should_require_approval_to_scan_a_mapped_form_stored_earlier(client, db, wire):
    _production_elsewhere(db)
    register(db, MAPPED)
    prove(db, "::ffff:5db8:d822")
    prove(db, MAPPED_HOST)

    answer = client.post(f"{SCANS}/dast", headers=token(db, UserRole.DEVELOPER),
                         json={"enable_write_access": True})  # fmt: skip

    assert answer.status_code == 403 and wire == [], answer.text


@pytest.mark.parametrize("stored", ["https://user@app.example.com", "https://x\\@app.example.com/",
                                    "https://app.example.com/a b"])  # fmt: skip
def test_should_still_see_a_production_server_stored_before_the_address_rules(client, db, wire, stored):
    _production_elsewhere(db, stored)

    answer = _put(client, db, PUBLIC)

    assert answer.status_code == 403, answer.text


@pytest.mark.parametrize("address", ["::ffff:10.0.0.9", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"])
def test_should_block_a_name_that_resolves_to_a_wrapped_internal_address(address):
    def resolver(host, port, *_args):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, port, 0, 0))]

    with pytest.raises(TargetGuardError):
        validate_target_url("https://sneaky.example.com", resolver=resolver)


@pytest.mark.parametrize("url", ["http://[::ffff:127.0.0.1]:8000", "http://[::ffff:169.254.169.254]",
                                 "http://[64:ff9b::7f00:1]", "http://sneaky.example.com"])  # fmt: skip
def test_should_block_wrapped_loopback_and_metadata_even_when_private_is_allowed(url):
    def resolver(host, port, *_args):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:169.254.169.254", port, 0, 0))]

    with pytest.raises(TargetGuardError):
        validate_target_url(url, allow_private=True, resolver=resolver)


# --- login addresses given with a scan request -------------------------------

BAD_LOGINS = ["http://169.254.169.254/latest/x", "https://other.example.com/login",
              "http://app.example.com/login", "https://app.example.com@other.example.com/login", "", 7]  # fmt: skip


def _form(url):
    return {"form": {"login_url": url, "login_request_body": "u={%username%}", "username": "u",
                     "password": "p"}}  # fmt: skip


def _oauth(url):
    return {"oauth_client_credentials": {"token_endpoint": url, "client_id": "c", "client_secret": "s"}}


@pytest.mark.parametrize("bad", BAD_LOGINS)
@pytest.mark.parametrize("shape", [_form, _oauth])
@pytest.mark.parametrize(("route", "field"), [("dast", "auth_config"), ("dast", "secondary_auth_config"),
                                              ("dast", "admin_auth_config"), ("api-scan", "auth_config"),
                                              ("api-scan", "secondary_auth_config")])  # fmt: skip
def test_should_refuse_a_login_address_off_the_registered_origin(client, db, wire, bad, shape, route, field):
    register(db)
    prove(db)

    answer = client.post(f"{SCANS}/{route}", headers=token(db, UserRole.DEVELOPER),
                         json={"enable_zap": True, field: shape(bad)})  # fmt: skip

    assert answer.status_code == 400 and wire == [] and len(db.scans.docs) == 3, answer.text


@pytest.mark.parametrize("shape", [_form, _oauth])
def test_should_keep_a_login_address_on_the_registered_origin(client, db, wire, shape):
    register(db)
    config = shape("https://APP.example.com/login")

    answer = client.post(f"{SCANS}/dast", headers=token(db, UserRole.DEVELOPER),
                         json={"enable_zap": True, "auth_config": config})  # fmt: skip

    assert answer.status_code == 200, answer.text
    sent = next(iter(wire[0]["auth_config"].values()))
    assert f"{PUBLIC}/login" in sent.values()


@pytest.mark.parametrize("key", ["form", "oauth_client_credentials"])
def test_should_refuse_login_settings_that_are_not_an_object(client, db, wire, key):
    register(db)

    answer = client.post(f"{SCANS}/dast", headers=token(db, UserRole.DEVELOPER),
                         json={"enable_zap": True, "auth_config": {key: "http://169.254.169.254/"}})  # fmt: skip

    assert answer.status_code == 400 and wire == [], answer.text


# --- addresses that are not scan targets keep their credentials --------------

HOOK = "https://user:t%40k@hooks.example.com/x"


def test_should_still_store_and_deliver_a_webhook_with_credentials(client, db, wire, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda h, p, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                                                ("93.184.216.40", p or 0))])  # fmt: skip
    assert validate_target_url(HOOK, allow_userinfo=True) == HOOK
    answer = client.post("/api/webhooks", headers=token(db, UserRole.ADMIN),
                         json={"url": HOOK, "events": ["scan.completed"]})  # fmt: skip
    assert answer.status_code == 200 and answer.json()["url"] == HOOK, answer.text


@pytest.mark.parametrize("url", ["https://evil.example.net\\@hooks.example.com/",
                                 "https://a@b@hooks.example.com/", "https://u@hooks%2eexample.com/"])  # fmt: skip
def test_should_still_refuse_an_ambiguous_webhook_address(url):
    with pytest.raises(TargetGuardError):
        validate_target_url(url, allow_userinfo=True)


@pytest.mark.asyncio
async def test_should_deliver_to_a_stored_webhook_with_credentials(db, wire, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda h, p, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                                                ("93.184.216.40", p or 0))])  # fmt: skip
    db.webhooks.docs.append({"id": "h1", "url": HOOK, "events": ["scan.completed"], "status": "active"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))) as client:
        assert await webhooks.dispatch_webhook_event(db, "scan.completed", {}, http_client=client) == 1


# --- a refusal in the worker is an ending too ---------------------------------


@pytest.mark.asyncio
async def test_should_tell_the_webhook_when_the_worker_refuses_a_queued_scan(db, wire, monkeypatch):
    repo = register(db, target_environment="production")
    sent: list[tuple] = []

    async def dispatch(_db, event, payload, **_kwargs):
        sent.append((event, payload["scan_id"], payload["status"]))
        return 1

    monkeypatch.setattr(live_policy, "dispatch_webhook_event", dispatch)
    scan = {"id": "s-q", "repo_id": "repo-1", "status": "queued", "target_url": PUBLIC,
            "job": {"options": {"scan_type": "dast"}}}  # fmt: skip
    db.scans.docs.append(dict(scan))

    await live_jobs.run_live_job(db, scan, repo)

    assert sent == [("scan.completed", "s-q", "failed")] and wire == []


# --- the recording proxy follows the same production rule ---------------------


@pytest.mark.parametrize("environment", [None, "staging"])
def test_should_not_proxy_a_server_that_counts_as_production(client, db, wire, monkeypatch, environment):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "recording_proxy")
    _production_elsewhere(db)
    register(db, target_environment=environment)

    monkeypatch.setattr(ingest, "_PROXIES", {})
    monkeypatch.setattr(ingest.RecordingProxy, "start", _no_listener)

    answer = client.post("/api/repositories/repo-1/proxy/start", headers=token(db, UserRole.ADMIN))

    assert answer.status_code == 409 and "production" in answer.text, answer.text


async def _no_listener(_self):
    return 1
