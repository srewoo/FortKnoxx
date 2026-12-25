"""Rejected credentials are throttled; people with good ones are not."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.hardening import install_hardening
from api.routes import auth_session
from auth import api_auth
from tests.auth_app import (
    GOOD,
    PROTECTED,
    auth_defaults,  # noqa: F401 - autouse fixture
    build_app,
    client_for,
    from_address,
    get,
    guess,
    login,
)


def _enroll(client: TestClient, token: str) -> int:
    body = {"runner_name": "r", "enrollment_token": token}
    return client.post("/api/runners/enroll", json=body).status_code


def _heartbeat(client: TestClient, token: str) -> int:
    return client.post(
        "/api/runners/heartbeat", json={}, headers={"Authorization": f"Bearer {token}"}
    ).status_code


@pytest.mark.parametrize(
    "attempt",
    [
        login,
        get,
        lambda c, t: get(c, t, "/api/auth/me"),
        _enroll,
        _heartbeat,
        lambda c, t: c.get(PROTECTED, headers={"Cookie": f"fk_session={t}"}).status_code,
    ],
    ids=["session", "any-protected-route", "me", "enroll", "runner", "cookie"],
)
def test_guessing_is_throttled_wherever_a_credential_is_checked(attempt):
    client = client_for()
    assert [attempt(client, guess(n)) for n in range(10)] == [401] * 10
    assert attempt(client, guess(10)) == 429


def test_the_refusal_says_when_to_retry():
    client = client_for()
    for n in range(10):
        get(client, guess(n))
    blocked = client.get(PROTECTED, headers={"Authorization": f"Bearer {guess(10)}"})
    seconds = int(blocked.headers["retry-after"])
    assert 0 < seconds <= 61
    assert f"{seconds} seconds" in blocked.json()["detail"]
    assert blocked.headers["x-content-type-options"] == "nosniff"


def test_requests_without_a_credential_are_not_guesses():
    client = client_for()
    assert [client.get("/api/auth/me").status_code for _ in range(30)] == [401] * 30
    assert login(client, GOOD) == 204
    assert client.get("/api/auth/me", headers={"Cookie": f"fk_session={GOOD}"}).status_code == 200


def test_repeating_one_stale_credential_does_not_use_up_the_budget():
    """An open tab with a revoked cookie must not lock its user out."""
    client = client_for()
    assert [get(client, guess(1)) for _ in range(30)] == [401] * 30
    assert login(client, GOOD) == 204


def test_successful_logins_are_never_counted():
    client = client_for()
    assert [login(client, GOOD) for _ in range(50)] == [204] * 50


def _parallel(monkeypatch, tokens: list[str]) -> tuple[list[int], int]:
    """Status codes of simultaneous requests, and how many credentials were checked."""
    checked: list[str] = []

    async def slow(token: str):
        checked.append(token)
        await asyncio.sleep(0.02)
        return api_auth.verify_token(token)

    monkeypatch.setattr(api_auth, "resolve_token", slow)

    async def burst() -> list[httpx.Response]:
        transport = httpx.ASGITransport(app=build_app())
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await asyncio.gather(
                *(client.get("/api/auth/me", headers={"Authorization": f"Bearer {t}"}) for t in tokens)
            )

    responses = asyncio.run(burst())
    return [r.status_code for r in responses], len(checked)


def test_parallel_valid_requests_are_all_served(monkeypatch):
    codes, _ = _parallel(monkeypatch, [GOOD] * 30)
    assert codes == [200] * 30


def test_parallel_requests_with_many_valid_tokens_are_all_served(monkeypatch):
    tokens = [f"valid-token-number-{n:04d}" for n in range(30)]
    monkeypatch.setenv("FORTKNOXX_API_TOKENS", ",".join(tokens))
    api_auth.configured_token_hashes.cache_clear()
    codes, _ = _parallel(monkeypatch, tokens)
    assert codes == [200] * 30


def test_parallel_guesses_cannot_all_slip_in(monkeypatch):
    codes, checked = _parallel(monkeypatch, [guess(n) for n in range(50)])
    assert checked == 10
    assert sorted(codes) == [401] * 10 + [429] * 40


def _database_down(patch) -> None:
    async def broken(token: str):
        if principal := api_auth.verify_token(token):
            return principal
        raise ConnectionError("database down")

    patch.setattr(api_auth, "resolve_token", broken)
    patch.setattr(auth_session, "resolve_token", broken)


@pytest.mark.parametrize("attempt", [get, login], ids=["bearer", "session"])
def test_guessing_stays_throttled_during_a_database_outage(monkeypatch, attempt):
    """Environment tokens need no database, so their answer would give them away."""
    _database_down(monkeypatch)
    client = client_for()
    assert [attempt(client, guess(n)) for n in range(10)] == [500] * 10
    assert attempt(client, guess(10)) == 429
    assert attempt(client, GOOD) == 429


def test_one_client_retrying_during_an_outage_counts_once(monkeypatch):
    app = build_app()
    with monkeypatch.context() as patch:
        _database_down(patch)
        client = client_for(app)
        assert [get(client, guess(1)) for _ in range(30)] == [500] * 30
    assert get(client_for(app), GOOD) == 200


def test_each_address_has_its_own_budget(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_AUTH_RATE_LIMIT", "2")
    app = build_app()
    attacker = client_for(from_address(app, "10.0.0.1"))
    assert [login(attacker, guess(n)) for n in range(3)] == [401, 401, 429]
    assert login(client_for(from_address(app, "10.0.0.2")), GOOD) == 204
    # A forged forwarding header does not buy a new budget.
    forged = attacker.post(
        "/api/auth/session", json={"token": guess(9)}, headers={"X-Forwarded-For": "1.2.3.4"}
    )
    assert forged.status_code == 429


def test_the_v1_alias_shares_the_budget(monkeypatch):
    from api.versioning import ApiV1AliasMiddleware

    monkeypatch.setenv("FORTKNOXX_AUTH_RATE_LIMIT", "1")
    app = build_app()
    app.add_middleware(ApiV1AliasMiddleware)
    client = client_for(app)
    assert login(client, guess(1)) == 401
    assert login(client, guess(2), "/api/v1/auth/session") == 429
    assert login(client, guess(3), "/api/auth/session/") in (307, 429)


def test_zero_turns_the_limit_off(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_AUTH_RATE_LIMIT", "0")
    client = client_for()
    assert [get(client, guess(n)) for n in range(30)] == [401] * 30


def test_the_window_expires(monkeypatch):
    from auth import throttle

    now = [1000.0]
    monkeypatch.setattr(throttle.time, "monotonic", lambda: now[0])
    monkeypatch.setenv("FORTKNOXX_AUTH_RATE_LIMIT", "1")
    client = client_for()
    assert [login(client, guess(1)), login(client, GOOD)] == [401, 429]
    now[0] += 61
    assert login(client, GOOD) == 204


def test_tracked_addresses_are_bounded(monkeypatch):
    from auth import throttle

    monkeypatch.setattr(throttle, "_MAX_KEYS", 3)
    limiter = throttle.AuthThrottle(limit=5)

    async def traffic() -> None:
        for n in range(20):
            async with limiter.attempt(f"10.0.0.{n}", guess(n)) as attempt:
                attempt.reject()
            async with limiter.attempt(f"10.0.0.{n}", f"valid-{n}"):
                pass

    asyncio.run(traffic())
    assert len(limiter) <= 3


@pytest.mark.parametrize("value", ["ten", "-1"])
def test_a_bad_limit_stops_startup(monkeypatch, value):
    monkeypatch.setenv("FORTKNOXX_AUTH_RATE_LIMIT", value)
    with pytest.raises(ValueError, match="FORTKNOXX_AUTH_RATE_LIMIT"):
        install_hardening(FastAPI())


def test_the_real_app_throttles_guesses(monkeypatch):
    from auth.throttle import AuthThrottle
    from server import app

    monkeypatch.setattr(app.state, "auth_throttle", AuthThrottle(app.state.auth_throttle.limit))
    client = TestClient(from_address(app, "192.0.2.77"))
    codes = [get(client, guess(n), "/api/repositories") for n in range(11)]
    assert codes == [401] * 10 + [429]
