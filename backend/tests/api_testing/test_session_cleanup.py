"""What the scan created is still removed, or reported, when a session ends before cleanup."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing import canary
from engines.api_testing.identities import Identity, IdentitySession, parse_recipe
from engines.api_testing.login_state import cleanup_allowed
from engines.api_testing.verify_login import VerifyContext, verify
from tests.api_testing.login_apps import BASE, client_for, json_recipe


def _notes(state: dict, expired_status: int = 401):
    def app(request):
        path = request.url.path
        if path == "/api/login":
            if json.loads(request.content)["password"] != "pw-ann" or state["closed"]:
                state["refused"] += 1
                return httpx.Response(401, json={})
            state["logins"] += 1
            token = f"t{state['logins']}"
            state["valid"].add(token)
            return httpx.Response(200, json={"token": token})
        if request.headers.get("authorization", "")[7:] not in state["valid"]:
            return httpx.Response(expired_status, json={})
        if path == "/api/me":
            return httpx.Response(200, json={"id": "1", "username": "ann"})
        if path == "/api/notes" and request.method == "POST":
            state["made"] = rid = str(int(state.get("made", 7)) + 1)
            state["notes"][rid] = json.loads(request.content)
            return httpx.Response(201, json={"id": rid})
        if path == "/api/notes":  # the listing that shows a new object was not there before
            return httpx.Response(200, json=[{"id": rid, **note} for rid, note in state["notes"].items()])
        rid = path.rsplit("/", 1)[1]
        if request.method == "DELETE":
            state["notes"].pop(rid, None)
            return httpx.Response(204)
        found = state["notes"].get(rid)
        return httpx.Response(200, json=found) if found else httpx.Response(404, json={})

    return app


def _state() -> dict:
    return {"logins": 0, "refused": 0, "valid": set(), "notes": {}, "closed": False}


async def _seed_expire_and_clean(state: dict, client, *, closed: bool = False, objects: int = 1):
    session = IdentitySession(Identity("ann", recipe=parse_recipe(json_recipe("ann"))), client)
    assert (await verify(session, VerifyContext(BASE, []))).state == "verified"
    registry = canary.CanaryRegistry()
    for _ in range(objects):
        assert await canary.seed(registry, session, f"{BASE}/api/notes")
    state["valid"].clear()  # server-side expiry just before cleanup
    state["closed"] = closed
    unchecked: list[str] = []
    with cleanup_allowed():
        failed = await canary.cleanup(registry, {"ann": session})
        survivors = await canary.verify_clean(registry, {"ann": session}, unchecked)
    return failed, survivors, unchecked


@pytest.mark.asyncio
@pytest.mark.parametrize("expired_status", [401, 403])
async def test_an_expired_session_is_signed_in_again_to_clean_up(expired_status):
    state = _state()
    async with client_for(_notes(state, expired_status)) as client:
        failed, survivors, unchecked = await _seed_expire_and_clean(state, client)
    assert (failed, survivors, unchecked, state["notes"]) == (0, [], [], {})


@pytest.mark.asyncio
async def test_what_cannot_be_checked_is_not_reported_as_clean():
    state = _state()
    async with client_for(_notes(state)) as client:
        failed, _, unchecked = await _seed_expire_and_clean(state, client, closed=True, objects=2)
    assert failed == 2 and len(unchecked) == 2 and len(state["notes"]) == 2
    assert state["refused"] == 1  # a refused password is not tried for every object


@pytest.mark.asyncio
async def test_one_unanswered_resend_does_not_stop_later_cleanup_logins():
    state = _state()
    app = _notes(state)
    timed_out: list[str] = []

    def flaky(request):
        signed = request.headers.get("authorization", "")[7:] in state["valid"]
        if request.method == "DELETE" and signed and not timed_out:
            timed_out.append(request.url.path)
            state["valid"].clear()  # the session ends again before the next delete
            raise httpx.ReadTimeout("slow", request=request)
        return app(request)

    async with client_for(flaky) as client:
        failed, _, _ = await _seed_expire_and_clean(state, client, objects=3)
    assert failed == 1 and len(state["notes"]) == 1


@pytest.mark.asyncio
async def test_a_401_that_means_forbidden_does_not_stop_later_cleanup_logins():
    state = _state()
    app = _notes(state)
    refused: list[str] = []

    def forbidding(request):
        signed = request.headers.get("authorization", "")[7:] in state["valid"]
        if request.method == "DELETE" and signed and request.url.path == (refused or [request.url.path])[0]:
            refused[:] = [request.url.path]
            state["valid"].clear()  # and the session ends before the next delete
            return httpx.Response(401, json={"detail": "admin only"})
        return app(request)

    async with client_for(forbidding) as client:
        failed, _, _ = await _seed_expire_and_clean(state, client, objects=3)
    assert failed == 1 and len(state["notes"]) == 1
