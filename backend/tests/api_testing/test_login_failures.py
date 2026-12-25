"""A login that did not happen is reported as failed, with a reason a person can act on."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing.identities import Exchange, Identity, IdentitySession, parse_recipe
from engines.api_testing.recipes import LoginFailed, login
from tests.api_testing.login_apps import BASE, SiteApp, client_for, form_recipe, json_recipe


async def _login(recipe: dict, app):
    async with client_for(app) as client:
        return await login(parse_recipe(recipe), client)


@pytest.mark.asyncio
@pytest.mark.parametrize(("wrong", "reason"), [("redirect", "login page"), ("form", "login form")])
async def test_wrong_password_is_not_a_success(wrong, reason):
    with pytest.raises(LoginFailed, match=reason) as failed:
        await _login(form_recipe("ann", "WRONG-secret"), SiteApp(wrong))
    assert "WRONG-secret" not in str(failed.value)


@pytest.mark.asyncio
async def test_hidden_fields_are_sent_without_being_configured():
    material = await _login(form_recipe("ann"), SiteApp())
    assert material.cookies["sid"]


@pytest.mark.asyncio
async def test_single_sign_on_says_it_needs_a_browser():
    def app(request):
        return httpx.Response(302, headers={"Location": "https://idp.example/authorize", "Set-Cookie": "s=1"})

    for recipe in (form_recipe("ann"), json_recipe("ann")):
        with pytest.raises(LoginFailed, match="single sign-on.*browser"):
            await _login(recipe, app)


@pytest.mark.asyncio
async def test_a_script_built_form_says_it_needs_a_browser():
    def app(_request):
        page = '<div id="root"></div><script src="/app.js"></script>'
        return httpx.Response(200, html=page, headers={"Set-Cookie": "anon=1"})

    with pytest.raises(LoginFailed, match="JavaScript.*browser"):
        await _login(form_recipe("ann"), app)


@pytest.mark.asyncio
async def test_json_login_that_only_sets_a_session_cookie():
    def app(request):
        if json.loads(request.content)["password"] != "pw-ann":
            return httpx.Response(401)
        return httpx.Response(200, json={"ok": True}, headers={"Set-Cookie": "session=abc"})

    assert (await _login(json_recipe("ann"), app)).cookies == {"session": "abc"}


@pytest.mark.asyncio
async def test_an_error_body_with_a_cookie_is_not_a_cookie_session():
    def app(_request):
        return httpx.Response(200, json={"error": "bad password"}, headers={"Set-Cookie": "session=anon"})

    with pytest.raises(LoginFailed, match="no token"):
        await _login(json_recipe("ann"), app)


def _csrf_api(seen: list):
    def app(request):
        if request.url.path == "/api/login":
            if request.headers.get("X-XSRF-TOKEN") != "a=b":
                return httpx.Response(419, headers={"Set-Cookie": "XSRF-TOKEN=a%3Db"})
            return httpx.Response(200, json={"ok": True}, headers={"Set-Cookie": "session=s1"})
        seen.append(request.headers.get("X-XSRF-TOKEN"))
        return httpx.Response(200)

    return app


@pytest.mark.asyncio
async def test_csrf_cookie_is_returned_as_a_header_at_login_and_on_later_writes():
    seen: list = []
    async with client_for(_csrf_api(seen)) as client:
        session = IdentitySession(Identity("ann", recipe=parse_recipe(json_recipe("ann"))), client)
        await session.send(Exchange("POST", f"{BASE}/api/things", json={}))
    assert seen == ["a=b"]
