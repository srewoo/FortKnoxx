"""Logins in real Chromium. Every outcome other than ``ok`` must name why."""

from __future__ import annotations

import asyncio
import time

import pytest
from login_app import PASSWORD, SESSION, TOKEN, TOTP_SECRET, USER, LoginApp, code_at

from fkx_browser.contract import LoginJob, LoginResult, Pin, Step, TokenFrom

pytestmark = pytest.mark.usefixtures("chromium")


def pin(host: str, app: LoginApp, kind: str = "target") -> Pin:
    return Pin(host=host, port=app.port, ip="127.0.0.1", kind=kind)


def job(app: LoginApp, page: str, **over: object) -> LoginJob:
    base = f"http://app.test:{app.port}"
    values = {"pins": [pin("app.test", app)], "login_url": f"{base}/{page}", "check_origin": base,
              "username": USER, "password": PASSWORD, "deadline_s": 40}  # fmt: skip
    return LoginJob(**{**values, **over})


def run(j: LoginJob) -> LoginResult:
    from fkx_browser.login import run_login

    return asyncio.run(run_login(j))


def test_a_login_form_built_by_script_yields_the_bearer_header(app):
    result = run(job(app, "login", capture_headers=["x-org-id"]))
    assert result.outcome == "ok", result
    assert result.headers["authorization"] == f"Bearer {TOKEN}"
    assert result.headers["x-org-id"] == "org-7"
    assert result.sandboxed is True
    assert [login["password"] for login in app.logins] == [PASSWORD]


def test_a_token_the_page_never_sends_is_read_from_the_named_storage_key_only(app):
    source = TokenFrom(storage="local", key="auth", json_path="access")
    result = run(job(app, "quiet-login", token_from=[source]))
    assert result.headers == {"authorization": f"Bearer {TOKEN}"}


def test_a_cookie_login_yields_the_httponly_session_cookie(app):
    result = run(job(app, "cookie-login"))
    assert result.outcome == "ok", result
    assert {c.name: c.value for c in result.cookies}["sid"] == SESSION


def test_a_wrong_password_is_reported_and_tried_once_without_the_password_in_the_message(app):
    result = run(job(app, "login", password="wrong-Secret-99"))
    assert result.outcome == "credentials_rejected", result
    assert len(app.logins) == 1
    assert "Wrong password" in result.page_message and "wrong-Secret-99" not in result.model_dump_json()


def test_two_screens_need_steps_and_say_so_without_them(app):
    assert run(job(app, "two-step")).outcome == "bad_step"
    steps = [Step(action="fill_username", selector="#u"), Step(action="click", selector="#next"),
             Step(action="fill_password", selector="input[type=password]"),
             Step(action="click", selector="#go")]  # fmt: skip
    result = run(job(app, "two-step", steps=steps))
    assert result.outcome == "ok", result
    assert [c.name for c in result.cookies if c.name == "sid"] == ["sid"]


def test_a_failing_step_names_its_number_and_action(app):
    steps = [Step(action="fill_username", selector="#u"), Step(action="click", selector="#nope", timeout_ms=500)]
    result = run(job(app, "two-step", steps=steps))
    assert (result.outcome, result.step_index, result.action) == ("bad_step", 1, "click")


def _codes(secret_codes: int = 3) -> list[dict[str, object]]:
    start = int(time.time()) // 30 * 30
    return [{"valid_from": start + 30 * i, "code": code_at(start + 30 * i)} for i in range(secret_codes)]


def test_a_one_time_code_screen_is_answered_with_the_current_code(app):
    result = run(job(app, "totp-login", codes=_codes()))
    assert result.outcome == "ok", result
    assert result.code_period is not None and TOTP_SECRET not in result.model_dump_json()


def test_a_one_time_code_screen_without_a_secret_is_unsupported(app):
    assert run(job(app, "totp-login")).outcome == "unsupported_second_factor"


def test_a_refused_code_is_not_retried(app):
    wrong = [{"valid_from": 0, "code": "000000"}]
    assert run(job(app, "totp-login", codes=wrong)).outcome == "totp_rejected"
    assert [f.get("code") for f in app.logins if "code" in f] == ["000000"]


def test_a_captcha_is_never_attempted(app):
    result = run(job(app, "captcha"))
    assert result.outcome == "unsupported_captcha", result
    assert app.logins == []


def test_a_passkey_prompt_is_unsupported(app):
    steps = [Step(action="click", selector="#key")]
    assert run(job(app, "passkey", steps=steps)).outcome == "unsupported_webauthn"


def test_a_redirect_login_at_an_allowed_identity_provider(app, other):
    app.idp_url, other.back_port = f"http://idp.test:{other.port}", str(app.port)
    pins = [pin("app.test", app), pin("idp.test", other, "identity")]
    result = run(job(app, "sso/start", pins=pins))
    assert result.outcome == "ok", result
    assert {c.name: c.value for c in result.cookies}["sid"] == SESSION
    assert "idp.test" not in str(result.headers)


def test_an_identity_provider_that_is_not_listed_is_never_contacted(app, other):
    app.idp_url = f"http://idp.test:{other.port}"
    result = run(job(app, "sso/start"))
    assert result.outcome == "blocked_host", result
    assert other.hits == [] and result.blocked_hosts.get("idp.test", 0) >= 1


def test_a_resource_host_is_never_filled(app, other):
    """A form served by a host that may only supply scripts must not receive the password."""
    app.idp_url, other.back_port = f"http://cdn.test:{other.port}", str(app.port)
    pins = [pin("app.test", app), pin("cdn.test", other, "resource")]
    result = run(job(app, "sso/start", pins=pins))
    assert result.outcome == "blocked_host" and other.logins == []


def test_a_form_posting_to_an_unlisted_host_sends_nothing_there(app, other):
    app.offsite_url = f"http://127.0.0.1:{other.port}"
    result = run(job(app, "offsite"))
    assert other.logins == [] and result.outcome != "ok"


def test_loopback_addresses_go_through_the_pinning_proxy_too(app, other):
    """Chromium bypasses a proxy for loopback by default; if it did here, the pins would mean nothing."""
    direct = job(app, "login", login_url=f"http://127.0.0.1:{other.port}/cookie-login")
    result = run(direct)
    assert result.outcome == "blocked_host" and other.hits == []
