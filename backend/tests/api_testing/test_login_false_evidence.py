"""Things that look like proof of a login and are not: noise, a busy server, a guest session."""

from __future__ import annotations

import secrets

import httpx
import pytest

from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config, parse_recipe
from engines.api_testing.recipes import login
from engines.api_testing.verify_login import VerifyContext, verify
from tests.api_testing.login_apps import BASE, client_for, form_recipe, json_recipe

FORM = '<form method="post" action="/login"><input name="username"><input type="password" name="password"></form>'
ANON = {"Set-Cookie": "sid=anon; Path=/"}


async def _state(app, recipe: dict, routes=()):
    async with client_for(app) as client:
        session = IdentitySession(Identity("ann", recipe=parse_recipe(recipe)), client)
        return await verify(session, VerifyContext(BASE, list(routes)))


def _noisy(kind: str):
    """Refuses every password with a 200; only the wording moves between two refusals."""
    posts: list[int] = []

    def app(request):
        if request.url.path != "/login":
            return httpx.Response(404)
        if request.method == "GET":
            return httpx.Response(200, html=FORM, headers=ANON)
        posts.append(1)
        body = "<p>Invalid password.</p>"
        if kind == "reference":
            body += f"<p>ref {secrets.choice(['abfe-cdda', 'dcba-eeff', 'faab-cbde'])}{len(posts) * 'x'}</p>"
        if kind == "forgot" and len(posts) >= 2:
            body += "<a href='/forgot'>Forgot your password?</a>"
        if kind == "tries":
            body += f"<p>You have {['four', 'three', 'two', 'one'][len(posts) - 1]} tries left</p>"
        return httpx.Response(200, html=body)

    return app


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["reference", "forgot", "tries"])
async def test_two_refusals_that_differ_only_in_wording_prove_nothing(kind):
    record = await _state(_noisy(kind), form_recipe("ann", "WRONG"))
    assert record.state == "unverified", record.reason


@pytest.mark.asyncio
async def test_a_cookie_that_appears_from_the_second_failure_proves_nothing():
    posts: list[int] = []

    def app(request):
        if request.url.path != "/login":
            return httpx.Response(404)
        if request.method == "GET":
            return httpx.Response(200, html=FORM, headers=ANON)
        posts.append(1)
        extra = {"Set-Cookie": "captcha_hint=1"} if len(posts) >= 2 else {}
        return httpx.Response(200, html="<p>Invalid password.</p>", headers=extra)

    assert (await _state(app, form_recipe("ann", "WRONG"))).state == "unverified"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [429, 500, 503, 403])
async def test_a_busy_public_page_is_not_a_closed_door(status):
    hits: list[int] = []

    def app(request):
        if request.url.path == "/login":
            page = FORM if request.method == "GET" else "<p>Invalid password</p>"
            return httpx.Response(200, html=page, headers=ANON)
        if request.url.path == "/dashboard":
            hits.append(1)
            return httpx.Response(status) if len(hits) <= 2 else httpx.Response(200, html="<h1>public</h1>")
        return httpx.Response(404)

    record = await _state(app, form_recipe("ann", "WRONG"))
    assert record.state != "verified", record.reason


@pytest.mark.asyncio
async def test_a_busy_answer_to_the_visitor_does_not_pass_a_configured_check():
    def app(request):
        if request.url.path == "/login":
            return httpx.Response(302, headers={"Location": "/", "Set-Cookie": "sid=anon"})
        return (
            httpx.Response(200, html="ok")
            if "sid=" in request.headers.get("cookie", "")
            else httpx.Response(503)
        )

    record = await _state(app, form_recipe("ann", check_url=f"{BASE}/account"))
    assert record.state == "unverified", record.reason


@pytest.mark.asyncio
async def test_a_guest_session_from_a_failed_form_login_is_not_a_login():
    def app(request):
        if request.url.path == "/login":
            if request.method == "GET":
                return httpx.Response(200, html=FORM)
            guest = {"Set-Cookie": f"sid=guest{secrets.randbelow(9)}; Path=/"}
            return httpx.Response(200, html="<p>Invalid password</p>", headers=guest)
        if request.url.path == "/dashboard":
            if "sid=" in request.headers.get("cookie", ""):
                return httpx.Response(200, html="<p>Welcome guest</p>")
            return httpx.Response(302, headers={"Location": "/login"})
        return httpx.Response(404)

    record = await _state(app, form_recipe("ann", "WRONG"))
    assert record.state == "failed", record.reason


@pytest.mark.asyncio
async def test_a_guest_identity_from_a_failed_json_login_is_not_a_login():
    def app(request):
        if request.url.path == "/api/login":
            return httpx.Response(
                200, json={"message": "Invalid credentials"}, headers={"Set-Cookie": "sid=guest"}
            )
        if request.url.path == "/api/me":
            if "sid=" in request.headers.get("cookie", ""):
                return httpx.Response(200, json={"id": "guest-123", "role": "guest"})
            return httpx.Response(401, json={})
        return httpx.Response(404)

    record = await _state(app, json_recipe("ann", "WRONG"))
    assert record.state == "failed", record.reason


SIGN_UP_FIRST = (
    '<form method="post" action="/register"><input name="username"><input type="password" name="password"></form>'
    + FORM
)


@pytest.mark.asyncio
@pytest.mark.parametrize("page", [SIGN_UP_FIRST, SIGN_UP_FIRST.replace("/login", "/authenticate")])
async def test_credentials_are_never_posted_to_the_sign_up_form(page):
    posts: list[str] = []

    def app(request):
        if request.method == "GET":
            return httpx.Response(200, html=page, headers=ANON)
        posts.append(request.url.path)
        return httpx.Response(302, headers={"Location": "/home", "Set-Cookie": "sid=good"})

    async with client_for(app) as client:
        await login(parse_recipe(form_recipe("ann")), client)
    assert "/register" not in posts and len(posts) == 1


@pytest.mark.asyncio
async def test_a_login_page_on_a_sister_host_still_posts_to_the_configured_address():
    def app(request):
        if request.method == "GET":
            return httpx.Response(301, headers={"Location": "https://www.app.test/login"})
        return httpx.Response(302, headers={"Location": "/home", "Set-Cookie": "sid=good"})

    async with client_for(app) as client:
        assert (await login(parse_recipe(form_recipe("ann")), client)).cookies == {"sid": "good"}


@pytest.mark.asyncio
async def test_a_static_token_is_proven_by_a_route_far_down_the_list():
    def app(request):
        if request.url.path.startswith("/api/pub"):
            return httpx.Response(200, json=[])
        if request.url.path == "/api/zorders":
            signed = request.headers.get("authorization")
            return httpx.Response(200, json=[{"id": 1}]) if signed else httpx.Response(401, json={})
        return httpx.Response(404)

    routes = [("GET", f"/api/pub{i:02d}") for i in range(10)] + [("GET", "/api/zorders")]
    async with client_for(app) as client:
        session = IdentitySession(identity_from_auth_config("primary", {"bearer_token": "good"}), client)
        assert (await verify(session, VerifyContext(BASE, routes))).state == "verified"


@pytest.mark.asyncio
async def test_a_noisy_refusal_page_does_not_block_a_working_login():
    """The control still works where the answer differs in more than wording."""

    def app(request):
        if request.url.path != "/login":
            return httpx.Response(404)
        if request.method == "GET":
            return httpx.Response(200, html=FORM, headers=ANON)
        if request.content.decode().endswith("&password=pw-ann"):
            return httpx.Response(302, headers={"Location": "/home", "Set-Cookie": "sid=good"})
        return httpx.Response(200, html=f"<p>Invalid. ref {secrets.token_hex(4)}</p>")

    assert (await _state(app, form_recipe("ann"))).state == "verified"
