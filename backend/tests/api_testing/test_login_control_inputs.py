"""A wrong password must differ from the configured one only in being wrong."""

from __future__ import annotations

from urllib.parse import parse_qsl

import httpx
import pytest

from engines.api_testing.identities import Identity, IdentitySession, parse_recipe
from engines.api_testing.login_signals import signature
from engines.api_testing.verify_login import VerifyContext, verify
from tests.api_testing.login_apps import BASE, client_for, form_recipe

FORM = '<form method="post" action="/login"><input name="username"><input type="password" name="password"></form>'
ANON = {"Set-Cookie": "sid=anon; Path=/"}


async def _state(app, recipe: dict, routes=()):
    async with client_for(app) as client:
        session = IdentitySession(Identity("ann", recipe=parse_recipe(recipe)), client)
        return await verify(session, VerifyContext(BASE, list(routes)))


def _login_only(answer):
    """``answer(password)`` decides what a submitted password gets."""

    def app(request):
        if request.url.path != "/login":
            return httpx.Response(404)
        if request.method == "GET":
            return httpx.Response(200, html=FORM, headers=ANON)
        return answer(dict(parse_qsl(request.content.decode())).get("password", ""))

    return app


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 403, 413, 422])
async def test_a_length_rule_does_not_prove_a_wrong_password(status):
    def answer(password):
        if len(password) > 20:
            return httpx.Response(status, html="Password too long")
        return httpx.Response(200, html="<p>Invalid password</p>")

    record = await _state(_login_only(answer), form_recipe("ann", "WRONG-but-short"))
    assert record.state == "failed", record.reason


@pytest.mark.asyncio
@pytest.mark.parametrize("password", ["Abc-123-xyz", "!!!???", "päss wörd", "zZ9"])
async def test_the_wrong_password_keeps_length_and_character_classes(password):
    seen: list[str] = []

    def answer(sent):
        seen.append(sent)
        return httpx.Response(200, html="<p>Invalid password</p>")

    await _state(_login_only(answer), form_recipe("ann", password))
    wrong = [p for p in seen if p != password]
    kinds = lambda p: [(c.isupper(), c.islower(), c.isdigit(), c.isalnum()) for c in p]  # noqa: E731
    assert len(wrong) == 1 and kinds(wrong[0]) == kinds(password)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 403, 413, 422])
async def test_input_rejection_of_the_control_is_not_evidence(status):
    def answer(password):
        if password != "configured":
            return httpx.Response(status, html="Request blocked")
        return httpx.Response(200, html="<p>Invalid password</p>")

    record = await _state(_login_only(answer), form_recipe("ann", "configured"))
    assert record.state == "unverified", record.reason


@pytest.mark.asyncio
async def test_a_new_session_cookie_still_counts_when_wrong_passwords_get_400():
    def answer(password):
        if password != "right":
            return httpx.Response(400, json={"error": "Unable to log in"})
        return httpx.Response(200, json={}, headers={"Set-Cookie": "session=abc; Path=/"})

    record = await _state(_login_only(answer), form_recipe("ann", "right"))
    assert record.state == "verified", record.reason


@pytest.mark.asyncio
@pytest.mark.parametrize(("password", "nav", "state"), [
    ("not-it", "", "failed"),
    ("pw-ann", "<a href='/logout'>Log out</a>", "verified"),
    # Same redirect and cookie name either way, and nothing on the page but the name: not provable.
    ("pw-ann", "", "unverified"),
])  # fmt: skip
async def test_a_guest_page_that_echoes_the_name_is_not_a_login(password, nav, state):
    def app(request):
        path, cookie = request.url.path, request.headers.get("cookie", "")
        if path == "/login":
            if request.method == "GET":
                return httpx.Response(200, html=FORM)
            good = dict(parse_qsl(request.content.decode())).get("password") == "pw-ann"
            sid = "real" if good else "g1"
            return httpx.Response(302, headers={"Location": "/dashboard", "Set-Cookie": f"sid={sid}"})
        if path != "/dashboard":
            return httpx.Response(404)
        if "sid=real" in cookie:
            return httpx.Response(200, html="<h1>Orders of annie</h1>" + nav)
        if "sid=g1" in cookie:
            return httpx.Response(200, html="<p>No account yet for annie</p>")
        return httpx.Response(302, headers={"Location": "/login"})

    record = await _state(app, form_recipe("annie", password))
    assert record.state == state, record.reason


@pytest.mark.asyncio
async def test_a_token_is_proven_by_a_route_that_sorts_after_twenty_public_ones():
    def app(request):
        if request.url.path == "/api/zorders":
            signed = request.headers.get("authorization") == "Bearer good"
            return httpx.Response(200 if signed else 401, json={"items": [1]} if signed else {})
        return httpx.Response(200, json={"public": True})

    routes = [("GET", f"/api/pub{i:02d}") for i in range(40)] + [("GET", "/api/zorders")]
    record = await _state(app, {"kind": "static_header", "value": "Bearer good"}, routes)
    assert record.state == "verified", record.reason


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 403, 422])
@pytest.mark.parametrize("kind", ["json_login", "oauth2_password", "oauth2_client_credentials"])
async def test_a_token_login_is_proven_when_a_wrong_password_is_rejected_as_bad_input(kind, status):
    """OAuth2 answers a wrong password with 400 invalid_grant; the issued token is the evidence."""

    def app(request):
        if request.url.path not in ("/api/login", "/oauth/token"):
            return httpx.Response(404)
        if b"pw-ann" in request.content:
            return httpx.Response(200, json={"token": "T", "access_token": "T"})
        return httpx.Response(status, json={"error": "invalid_grant"})

    token = {"kind": kind, "token_url": f"{BASE}/oauth/token", "client_id": "c"}
    recipe = {
        "json_login": {
            "kind": kind,
            "login_url": f"{BASE}/api/login",
            "username": "ann",
            "password": "pw-ann",
        },
        "oauth2_password": {**token, "username": "ann", "password": "pw-ann"},
        "oauth2_client_credentials": {**token, "client_secret": "pw-ann"},
    }[kind]
    record = await _state(app, recipe)
    assert record.state == "verified", record.reason


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 403, 422])
async def test_a_refused_request_is_not_evidence_when_wording_says_nothing_of_blocking(status):
    def answer(password):
        if password != "configured":
            return httpx.Response(status, html="Request refused")
        return httpx.Response(200, html="<p>Invalid password</p>")

    record = await _state(_login_only(answer), form_recipe("ann", "configured"))
    assert record.state == "unverified" and "marks the configured answer" in record.reason


@pytest.mark.parametrize(("body", "throttled"), [
    ("Account locked", True), ("Too many attempts", True), ("Please solve the reCAPTCHA", True),
    ("Request blocked", False), ('{"unlocked": true}', False),
])  # fmt: skip
def test_throttle_words_are_not_found_inside_other_words(body, throttled):
    response = httpx.Response(200, text=body, request=httpx.Request("POST", BASE))
    assert signature(response).throttled is throttled
