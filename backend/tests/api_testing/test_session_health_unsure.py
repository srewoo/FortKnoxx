"""Signing out in ways that do not look like a refusal must not turn into anonymous testing."""

from __future__ import annotations

import json
import secrets

import httpx
import pytest

from engines.api_testing.identities import Exchange, Identity, IdentitySession, parse_recipe
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.verify_login import VerifyContext, verify
from tests.api_testing.login_apps import BASE, client_for, form_recipe, json_recipe

FORM = '<form method="post" action="/login"><input name="username"><input type="password" name="password"></form>'
ORDERS = Exchange("GET", f"{BASE}/api/orders")


class Revocable:
    """One good session which can be revoked; ``gone`` says what protected pages answer afterwards."""

    def __init__(self, gone: str) -> None:
        self.gone, self.alive, self.logins = gone, True, 0

    def __call__(self, request):
        path = request.url.path
        signed = "sid=good" in request.headers.get("cookie", "") and self.alive
        if path == "/login":
            if request.method == "GET":
                return httpx.Response(200, html=FORM)
            self.logins += 1
            if self.logins == 1:
                return httpx.Response(302, headers={"Location": "/home", "Set-Cookie": "sid=good"})
            return httpx.Response(200, html="<p>no</p>")
        if path not in ("/account", "/api/orders"):
            return httpx.Response(404)
        if signed:
            return httpx.Response(
                200,
                html="<h2>Your orders, ann</h2><ul><li>Order 1: two books</li></ul>"
                "<a href='/logout'>Log out</a>",
            )
        if self.alive:  # visitors are sent to sign in; only a revoked session gets the odd answers
            return httpx.Response(302, headers={"Location": "/login"})
        if self.gone == "home":
            return httpx.Response(302, headers={"Location": "/"})
        nonce = secrets.choice(["ab-cd", "ef-gh", "ij-kl"]) + secrets.choice("abcdefgh")
        return httpx.Response(200, html=f"<p>Welcome guest <b>{nonce}</b></p>")


@pytest.mark.asyncio
@pytest.mark.parametrize("gone", ["home", "nonce"])
async def test_a_changing_visitor_page_is_still_recognised_as_signed_out(gone):
    app = Revocable(gone)
    async with client_for(app) as client:
        session = IdentitySession(Identity("ann", recipe=parse_recipe(form_recipe("ann"))), client)
        assert (await verify(session, VerifyContext(BASE, [("GET", "/account")]))).state == "verified"
        await session.send(ORDERS)
        app.alive = False
        with pytest.raises(SessionUnavailable):
            await session.send(ORDERS)
            assert await session.still_logged_in() is False
            await session.send(ORDERS)
    assert session.login_record.state == "failed"


def _api(state: dict):
    def app(request):
        path = request.url.path
        if path == "/api/login":
            good = json.loads(request.content)["password"] == "pw-ann" and state["alive"]
            return httpx.Response(200, json={"token": "t"}) if good else httpx.Response(401, json={})
        if path == "/api/products/1":
            return httpx.Response(200, json={"id": 1})
        if path.startswith("/api/orders/"):
            if state["alive"] and request.headers.get("authorization"):
                return httpx.Response(200, json={"id": 7})
            return httpx.Response(state.get("gone", 401), json={})
        return httpx.Response(404)

    return app


@pytest.mark.asyncio
@pytest.mark.parametrize(("seen", "gone"), [(("orders/7", "products/1"), 401), (("products/1",), 401),
                                            (("products/1",), 404)])  # fmt: skip
async def test_a_public_page_is_never_the_proof_that_a_session_lives(seen, gone):
    state = {"alive": True, "gone": gone}
    async with client_for(_api(state)) as client:
        session = IdentitySession(Identity("ann", recipe=parse_recipe(json_recipe("ann"))), client)
        assert (await verify(session, VerifyContext(BASE, []))).state == "verified"
        for path in seen:
            await session.send(Exchange("GET", f"{BASE}/api/{path}"))
        state["alive"] = False
        with pytest.raises(SessionUnavailable):
            await session.send(Exchange("GET", f"{BASE}/api/orders/7"))
