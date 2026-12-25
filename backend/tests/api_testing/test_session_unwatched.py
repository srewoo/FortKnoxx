"""A session that nothing can be asked about must not be assumed to live."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing import login_gate
from engines.api_testing.identities import Exchange, Identity, IdentitySession, parse_recipe
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.proof import ProofResult, ProofTest
from engines.api_testing.verify_login import VerifyContext, verify
from tests.api_testing.login_apps import BASE, client_for, form_recipe, json_recipe

FORM = '<form method="post" action="/login"><input name="username"><input type="password" name="password"></form>'


def _soft_logout(state: dict, private: str):
    """Visitors and revoked sessions get 200 with an empty list; nothing is ever refused."""

    def app(request):
        path = request.url.path
        signed = "sid=good" in request.headers.get("cookie", "") and state["alive"]
        if path == "/login":
            if request.method == "GET":
                return httpx.Response(200, html=FORM)
            if b"pw-ann" in request.content:
                return httpx.Response(302, headers={"Location": "/", "Set-Cookie": "sid=good"})
            return httpx.Response(200, html="<p>no</p>")
        if path == private:
            return httpx.Response(200, json=[{"order": "two books"}] if signed else [])
        return httpx.Response(200, json=[{"public": True}])

    return app


def _denied_test(session: IdentitySession):
    test = ProofTest.__new__(ProofTest)
    test.test_id, test.target, test.cleanup = "T", "/api/zorders", None

    async def run(_test):
        await session.send(Exchange("GET", f"{BASE}/api/zorders"))
        return ProofResult(test, "denied", "refused", [])

    return test, run


@pytest.mark.asyncio
async def test_with_nothing_to_watch_a_denial_is_not_recorded():
    state = {"alive": True}
    async with client_for(_soft_logout(state, "/api/none")) as client:
        session = IdentitySession(Identity("ann", recipe=parse_recipe(form_recipe("ann"))), client)
        assert (await verify(session, VerifyContext(BASE, []))).state == "verified"
        assert await session.still_logged_in() is False
        test, run = _denied_test(session)
        result = await login_gate.run_signed_in(test, run)
        report = login_gate.report({"primary": session}, [test])
    assert result.outcome == "skipped" and "could not tell" in test.login_skip
    assert report["status"] == "partial" and report["skipped_tests"]


@pytest.mark.asyncio
async def test_a_watch_page_is_found_beyond_the_first_ten_routes():
    state = {"alive": True}
    routes = [("GET", f"/api/a{i:02d}") for i in range(12)] + [("GET", "/api/zorders")]
    async with client_for(_soft_logout(state, "/api/zorders")) as client:
        session = IdentitySession(Identity("ann", recipe=parse_recipe(form_recipe("ann"))), client)
        assert (await verify(session, VerifyContext(BASE, routes))).state == "verified"
        assert await session.still_logged_in() is True
        other = IdentitySession(session.identity, client)  # a later suite of the same scan
        assert await other.still_logged_in() is True
        state["alive"] = False
        test, run = _denied_test(session)
        result = await login_gate.run_signed_in(test, run)
    assert result.outcome == "skipped"


def _notes(notes: set[str]):
    def app(request):
        path = request.url.path
        if path == "/api/login":
            good = json.loads(request.content)["password"] == "pw-ann"
            return httpx.Response(200, json={"token": "t"}) if good else httpx.Response(401, json={})
        signed = bool(request.headers.get("authorization"))
        if path == "/api/admin":
            return httpx.Response(403, json={})
        if path.startswith("/api/notes/"):
            if not signed:
                return httpx.Response(401, json={})
            note = path.rsplit("/", 1)[1]
            return httpx.Response(200, json={"id": note}) if note in notes else httpx.Response(404, json={})
        return httpx.Response(404)

    return app


@pytest.mark.asyncio
async def test_a_deleted_object_that_was_learned_as_the_probe_is_not_a_lost_login():
    notes = {"9", "10"}
    async with client_for(_notes(notes)) as client:
        session = IdentitySession(Identity("ann", recipe=parse_recipe(json_recipe("ann"))), client)
        assert (await verify(session, VerifyContext(BASE, []))).state == "verified"
        await session.send(Exchange("GET", f"{BASE}/api/notes/9"))
        notes.discard("9")
        with pytest.raises(SessionUnavailable, match="could not tell"):
            await session.send(Exchange("GET", f"{BASE}/api/admin"))
        assert session.login_record.state == "verified" and not session.login_record.lost
        await session.send(Exchange("GET", f"{BASE}/api/notes/10"))  # learns another
        assert (await session.send(Exchange("GET", f"{BASE}/api/admin"))).status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "body"), [(403, {}), (200, None), (200, {}), (400, {"error": "gone"})])
async def test_a_deleted_learned_probe_answering_otherwise_is_not_a_lost_login(status, body):
    notes, logins = {"9"}, []

    def app(request):
        path = request.url.path
        if path == "/api/login":
            if json.loads(request.content)["password"] != "pw-ann":
                return httpx.Response(401, json={})
            logins.append(1)
            return httpx.Response(200, json={"token": "t"})
        if path == "/api/admin":
            return httpx.Response(403, json={})
        if path.startswith("/api/notes/"):
            if not request.headers.get("authorization"):
                return httpx.Response(401, json={})
            note = path.rsplit("/", 1)[1]
            if note in notes:
                return httpx.Response(200, json={"id": note, "text": "private"})
            return httpx.Response(status, json=body)
        return httpx.Response(404)

    async with client_for(app) as client:
        session = IdentitySession(Identity("ann", recipe=parse_recipe(json_recipe("ann"))), client)
        assert (await verify(session, VerifyContext(BASE, []))).state == "verified"
        await session.send(Exchange("GET", f"{BASE}/api/notes/9"))
        notes.discard("9")
        before = len(logins)
        with pytest.raises(SessionUnavailable, match="could not tell"):
            await session.send(Exchange("GET", f"{BASE}/api/admin"))
    assert session.login_record.state == "verified" and not session.login_record.lost
    assert len(logins) == before + 1 and session.probe is None
