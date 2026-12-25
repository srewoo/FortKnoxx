"""A ZAP run is called authenticated only when something proved the target accepted the login."""

from __future__ import annotations

import asyncio

import httpx
import pytest
import yaml

from engines.api_testing.scan_support import run_status
from scanners.zap import AuthConfig, FormAuthConfig
from scanners.zap_dast_scanner import _coerce_auth
from tests.zap_support import Broker, config, scanner


def _protected(header: str, value: str):
    def target(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/me":
            return httpx.Response(200)
        return httpx.Response(200 if request.headers.get(header) == value else 401)

    return target


def _scan(monkeypatch, tmp_path, auth, target=None):
    broker = Broker(tmp_path)
    zap = scanner(monkeypatch, broker, target)
    asyncio.run(zap.scan_with_config(config(auth=_coerce_auth(auth))))
    return run_status(zap), yaml.safe_load(broker.plan)


def _rules(plan: dict) -> dict[str, str]:
    jobs = [j for j in plan["jobs"] if j["type"] == "replacer"]
    return {r["matchString"]: r["replacementString"] for j in jobs for r in j["rules"]}


@pytest.mark.parametrize("auth", [
    {"headers": {"X-API-Key": "k1"}},
    {"headers": {"Authorization": "Token abc"}},
    {"headers": {"X-Auth-Token": "t9"}},
    {"headers": {"X-API-Key": "k1"}, "cookie": "sid=1"},
    {"bearer_token": "b", "cookie": "sid=1", "headers": {"X-Tenant": "7"}},
])  # fmt: skip
def test_every_header_of_a_saved_user_reaches_zap(monkeypatch, tmp_path, auth):
    sent = dict(auth.get("headers") or {})
    if auth.get("cookie"):
        sent["Cookie"] = auth["cookie"]
    if auth.get("bearer_token"):
        sent["Authorization"] = f"Bearer {auth['bearer_token']}"
    name, value = next(iter(sent.items()))
    result, plan = _scan(monkeypatch, tmp_path, {**auth, "user_id": "u1"}, _protected(name, value))
    assert _rules(plan) == sent
    assert (result["status"], result["auth_state"]) == ("completed", "authenticated")


@pytest.mark.parametrize("auth", [
    {"oauth_client_credentials": {"token_endpoint": "http://idp/t", "client_id": "c", "client_secret": "s"}},
    {"api_key": "k"},
    {"headers": {"X-Key": "a\r\nHost: evil"}},
    {"headers": {}, "cookie": "", "bearer_token": None, "user_id": "u"},
])  # fmt: skip
def test_a_login_zap_cannot_be_given_is_an_unauthenticated_partial_run(monkeypatch, tmp_path, auth):
    result, plan = _scan(monkeypatch, tmp_path, auth)
    assert (result["status"], result["auth_state"]) == ("partial", "unauthenticated")
    assert "without" in result["reason"] and not _rules(plan)
    assert "authentication" not in plan["env"]["contexts"][0]


def test_a_refused_login_is_reported_as_unauthenticated(monkeypatch, tmp_path):
    result, _ = _scan(
        monkeypatch, tmp_path, {"bearer_token": "stale"}, _protected("Authorization", "Bearer new")
    )
    assert (result["status"], result["auth_state"]) == ("partial", "unauthenticated")


def test_a_login_nothing_can_confirm_is_unverified(monkeypatch, tmp_path):
    result, _ = _scan(monkeypatch, tmp_path, {"bearer_token": "b"}, lambda request: httpx.Response(200))
    assert (result["status"], result["auth_state"]) == ("partial", "unverified")


def test_a_form_login_is_unverified(monkeypatch, tmp_path):
    form = FormAuthConfig(login_url="http://app.test/login", login_request_body="u={%username%}",
                          username="a", password="p", logged_in_indicator_regex="hi")  # fmt: skip
    zap = scanner(monkeypatch, Broker(tmp_path))
    asyncio.run(zap.scan_with_config(config(auth=AuthConfig(form=form))))
    assert (run_status(zap)["status"], run_status(zap)["auth_state"]) == ("partial", "unverified")


def test_a_run_without_a_login_is_completed_and_says_it_was_unauthenticated(monkeypatch, tmp_path):
    result, _ = _scan(monkeypatch, tmp_path, None)
    assert (result["status"], result["auth_state"]) == ("completed", "unauthenticated")


def test_the_login_check_stays_on_the_target_and_off_addresses_that_act(monkeypatch, tmp_path):
    seen: list[str] = []

    def target(request):
        seen.append(str(request.url))
        return httpx.Response(200)

    zap = scanner(monkeypatch, Broker(tmp_path), target)
    seeds = ["http://app.test/api/orders", "http://app.test/logout", "http://app.test/createdb",
             "http://evil.test/api", "http://app.test.evil.test/api"]  # fmt: skip
    asyncio.run(zap.scan_with_config(config(auth=_coerce_auth({"bearer_token": "b"}), seed_urls=seeds)))
    assert seen and all(u.startswith("http://app.test/") or u == "http://app.test" for u in seen)
    assert "http://app.test/api/orders" in seen
    assert not any("logout" in u or "createdb" in u for u in seen)
