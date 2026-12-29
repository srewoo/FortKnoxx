"""Server-side sessions: what ends them, CSRF, and the token sign-in that keeps working."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from tests.identity.support import BASE, ENV_ADMIN, World, signin_error

ME = "/api/auth/me"


def _token_sign_in(browser: TestClient, token: str = ENV_ADMIN):
    return browser.post("/api/auth/session", json={"token": token})


@pytest.fixture
def plain(monkeypatch):
    """An install that has never heard of SSO, over plain http, with no cookie settings."""
    w = World(monkeypatch)
    from server import app

    monkeypatch.setattr(app.state, "sso", None, raising=False)
    monkeypatch.setattr(app.state, "auth_throttle", None, raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    w.plain = lambda: TestClient(app, raise_server_exceptions=False)
    yield w


def test_should_keep_token_sign_in_working_without_any_new_setting(plain):
    browser = plain.plain()
    response = _token_sign_in(browser)
    assert response.status_code == 204
    cookie = next(c for c in response.headers.get_list("set-cookie") if c.startswith("fk_session="))
    assert "path=/api" in cookie.lower() and "secure" not in cookie.lower()
    assert ENV_ADMIN not in cookie  # the cookie is no longer the token
    me = browser.get(ME).json()
    assert (me["kind"], me["role"], me["auth_method"], me["user"]) == ("env_token", "admin", "token", None)
    config = browser.get("/api/auth/config").json()
    assert config == {"sso": {"enabled": False, "name": None, "status": "off"}, "token_login": True,
                      "mfa_required_for_sso": False}  # fmt: skip
    assert browser.get("/api/auth/oidc/login").status_code == 404
    assert browser.get("/api/auth/oidc/callback").status_code == 404


def test_should_leave_bearer_tokens_exactly_as_they_were(plain):
    headers = {"Authorization": f"Bearer {ENV_ADMIN}"}
    client = plain.plain()
    assert client.get(ME, headers=headers).status_code == 200
    # No cookie, so no CSRF token is asked for.
    assert client.post("/api/tenants", json={"slug": "x", "name": "x"}, headers=headers).status_code != 403


def test_should_not_accept_a_raw_token_as_a_cookie(plain):
    client = plain.plain()
    assert client.get(ME, headers={"Cookie": f"fk_session={ENV_ADMIN}"}).status_code == 401


def test_should_require_the_csrf_token_on_every_change_made_with_the_cookie(plain):
    browser = plain.plain()
    _token_sign_in(browser)
    token = browser.get(ME).json()["csrf_token"]
    body = {"name": "ci", "role": "admin"}
    for headers in ({}, {"X-CSRF-Token": "wrong"}, {"X-CSRF-Token": ""}):
        refused = browser.post("/api/tokens", json=body, headers=headers)
        assert (refused.status_code, refused.json()["detail"]) == (403, {"code": "csrf"})
    assert plain.db.api_tokens.docs == []
    assert browser.post("/api/tokens", json=body, headers={"X-CSRF-Token": token}).status_code == 201
    assert browser.delete("/api/auth/session").status_code == 403
    assert browser.get(ME).status_code == 200


def test_should_refuse_a_sign_in_that_a_foreign_form_could_send(plain):
    for headers in (
        {"Content-Type": "text/plain"},
        {"Content-Type": "application/x-www-form-urlencoded"},
        {},
    ):
        response = plain.plain().post(
            "/api/auth/session", content=f'{{"token": "{ENV_ADMIN}"}}', headers=headers
        )
        assert response.status_code == 415, headers
    assert plain.db.sessions.docs == []


def test_should_end_the_session_on_sign_out(plain):
    browser = plain.plain()
    _token_sign_in(browser)
    value = browser.cookies.get("fk_session")
    csrf = browser.get(ME).json()["csrf_token"]
    assert browser.delete("/api/auth/session", headers={"X-CSRF-Token": csrf}).status_code == 204
    replay = plain.plain()
    assert replay.get(ME, headers={"Cookie": f"fk_session={value}"}).status_code == 401
    assert replay.delete("/api/auth/session", headers={"Cookie": f"fk_session={value}"}).status_code == 204
    assert "auth.signout" in plain.actions()


def _age(world, **fields: timedelta) -> None:
    for doc in world.db.sessions.docs:
        for name, delta in fields.items():
            doc[name] = (datetime.now(UTC) - delta).replace(tzinfo=None)  # as Motor returns it


@pytest.mark.parametrize(
    "fields",
    [{"last_seen_at": timedelta(minutes=31)}, {"expires_at": timedelta(seconds=1)}],
    ids=["idle", "absolute"],
)
def test_should_time_a_session_out(world, fields):
    browser = world.sign_in()
    _age(world, **fields)
    assert browser.get(ME).status_code == 401


@pytest.mark.parametrize(
    "change",
    [{"disabled_at": "2026-12-01"}, {"role": None}, {"tenant_id": "acme"}],
    ids=["disabled", "no-role", "moved-tenant"],
)
def test_should_drop_a_session_when_the_user_row_changes(world, change):
    browser = world.sign_in()
    world.db.users.docs[0].update(change)
    assert browser.get(ME).status_code == 401


def test_should_stop_token_sessions_when_the_token_or_the_setting_goes(world, monkeypatch):
    from auth import api_auth

    browser = world.browser()
    assert _token_sign_in(browser).status_code == 204
    assert browser.get(ME).status_code == 200
    monkeypatch.setenv("FORTKNOXX_UI_TOKEN_LOGIN", "false")
    assert browser.get(ME).status_code == 401
    assert _token_sign_in(world.browser()).status_code == 403
    monkeypatch.delenv("FORTKNOXX_UI_TOKEN_LOGIN")
    monkeypatch.setenv("FORTKNOXX_ENV_TOKENS", "disabled")
    assert browser.get(ME).status_code == 401
    assert world.browser().get(ME, headers={"Authorization": f"Bearer {ENV_ADMIN}"}).status_code == 401
    monkeypatch.delenv("FORTKNOXX_ENV_TOKENS")
    monkeypatch.setenv("FORTKNOXX_API_TOKENS", "another-token-0123456789abcdef")
    api_auth.configured_token_hashes.cache_clear()
    assert browser.get(ME).status_code == 401


def test_should_need_mfa_when_told_to_and_close_the_token_way_round(world):
    world.configure(OIDC_REQUIRE_MFA="amr")
    browser = world.browser()
    assert signin_error(world.finish(browser, world.start(browser))) == "mfa_required"
    assert _token_sign_in(world.browser()).status_code == 403
    assert world.browser().get("/api/auth/config").json()["mfa_required_for_sso"] is True
    signed_in = world.sign_in(amr=["pwd", "mfa"])
    assert signed_in.get(ME).json()["mfa"] == "required_and_verified"


@pytest.mark.parametrize("acr", [None, "urn:weak"])
def test_should_check_the_returned_acr_not_only_ask_for_it(world, acr):
    world.configure(OIDC_REQUIRE_MFA="acr", OIDC_ACR_VALUES="urn:mfa")
    browser = world.browser()
    world.idp.claims["acr"] = acr
    response = browser.get("/api/auth/oidc/login")
    assert "acr_values=urn%3Amfa" in response.headers["location"]
    assert (
        signin_error(world.finish(browser, world.idp.authorize(response.headers["location"])))
        == "mfa_required"
    )


def test_should_limit_how_often_a_client_can_start_a_sign_in(world, monkeypatch):
    from auth.throttle import AuthThrottle
    from server import app

    monkeypatch.setattr(app.state.sso, "login_throttle", AuthThrottle(3))
    codes = [world.browser().get("/api/auth/oidc/login").status_code for _ in range(4)]
    assert codes == [302, 302, 302, 429]


def test_should_throttle_refused_callbacks(world, monkeypatch):
    from auth.throttle import AuthThrottle
    from server import app

    monkeypatch.setattr(app.state, "auth_throttle", AuthThrottle(2))
    browser = world.browser()
    codes = [signin_error(browser.get(f"/api/auth/oidc/callback?code=x&state={n}")) for n in range(3)]
    assert codes == ["state_mismatch", "state_mismatch", "rate_limited"]
    assert BASE in browser.get("/api/auth/oidc/callback?state=9").headers["location"]
