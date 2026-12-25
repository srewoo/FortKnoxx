"""A signed-in browser rides out a block; nobody can use that to confirm a guess."""

from __future__ import annotations

import hashlib

import pytest

from auth import api_auth
from tests.auth_app import (
    GOOD,
    PROTECTED,
    auth_defaults,  # noqa: F401 - autouse fixture
    block,
    build_app,
    client_for,
    from_address,
    get,
    guess,
    login,
)


def test_a_signed_in_browser_keeps_working_while_guesses_are_refused():
    """One guesser behind a shared address must not sign everybody else out."""
    app = build_app()
    browser, attacker = client_for(app), client_for(app)
    assert login(browser, GOOD) == 204
    block(attacker)
    assert browser.get(PROTECTED).status_code == 200
    assert login(browser, GOOD) == 204


@pytest.mark.parametrize("address", ["203.0.113.9", "10.0.0.5"], ids=["elsewhere", "shared"])
def test_a_token_in_use_cannot_be_confirmed_by_guessing(address):
    """While blocked, the right token and a wrong one must get the same answer."""
    app = build_app()
    user = client_for(from_address(app, "10.0.0.5"))
    assert login(user, GOOD) == 204
    assert get(client_for(from_address(app, "10.0.0.5")), GOOD) == 200
    attacker = client_for(from_address(app, address))
    block(attacker)
    assert get(attacker, GOOD) == 429
    assert login(attacker, GOOD) == 429
    assert attacker.get(PROTECTED, headers={"Cookie": f"fk_session={GOOD}"}).status_code == 429


def test_a_made_up_device_proof_opens_nothing():
    app = build_app()
    assert login(client_for(app), GOOD) == 204
    attacker = client_for(app)
    block(attacker)
    forged = f"fk_session={GOOD}; fk_device={hashlib.sha256(GOOD.encode()).hexdigest()}"
    assert attacker.get(PROTECTED, headers={"Cookie": forged}).status_code == 429


def test_a_device_proof_covers_only_the_token_it_was_issued_for():
    app = build_app()
    browser = client_for(app)
    assert login(browser, GOOD) == 204
    block(client_for(app))
    assert get(browser, guess(99)) == 429


def test_the_device_proof_cookie_is_not_readable_by_scripts():
    response = client_for().post("/api/auth/session", json={"token": GOOD})
    cookie = next(c for c in response.headers.get_list("set-cookie") if c.startswith("fk_device="))
    lowered = cookie.lower()
    assert GOOD not in cookie
    assert "httponly" in lowered and "samesite=strict" in lowered and "path=/api" in lowered


def test_a_revoked_credential_is_still_rejected_for_a_known_device(monkeypatch):
    client = client_for()
    assert login(client, GOOD) == 204
    monkeypatch.setenv("FORTKNOXX_API_TOKENS", "another-token-0123456789")
    api_auth.configured_token_hashes.cache_clear()
    assert client.get(PROTECTED).status_code == 401
