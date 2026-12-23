"""JWT tampering probe: alg=none, weak-key crack, controlled-endpoint gate."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import socket

import httpx
import pytest

from engines.specialized.jwt_probe import (
    JwtProbe,
    crack_hs256,
    decode_jwt,
    forge_alg_none,
    forge_hs256,
)


def _b64(d: bytes) -> str:
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def _make_jwt(payload: dict, key: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    seg = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(payload).encode())}"
    sig = hmac.new(key.encode(), seg.encode(), hashlib.sha256).digest()
    return f"{seg}.{_b64(sig)}"


TOKEN = _make_jwt({"id": 5, "role": "user"}, "secret")


def test_decode_and_forge_alg_none():
    header, payload = decode_jwt(TOKEN)
    assert payload["id"] == 5
    none_tok = forge_alg_none(TOKEN)
    assert decode_jwt(none_tok)[0]["alg"] == "none"
    assert none_tok.endswith(".")


def test_crack_hs256_finds_weak_key_and_rejects_strong():
    assert crack_hs256(TOKEN) == "secret"
    strong = _make_jwt({"id": 5}, "9f3c-not-in-any-wordlist-7a21e4b8c6d0")
    assert crack_hs256(strong) is None


def test_forge_hs256_escalates_and_is_valid_under_key():
    forged = forge_hs256(TOKEN, "secret", escalate={"role": "admin"})
    assert decode_jwt(forged)[1]["role"] == "admin"
    assert crack_hs256(forged) == "secret"  # signature still valid


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )


def _server(*, verifies: bool):
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if request.url.path != "/rest/me":
            return httpx.Response(200, text="home")
        if not auth:
            return httpx.Response(401)
        if verifies:
            # Accept only the genuine token.
            return httpx.Response(200 if auth == TOKEN else 401, json={"id": 5})
        # Broken: accept any structurally-present token.
        return httpx.Response(200, json={"id": 5})
    return handler


@pytest.mark.asyncio
async def test_should_flag_alg_none_when_server_does_not_verify():
    async with httpx.AsyncClient(transport=httpx.MockTransport(_server(verifies=False))) as client:
        findings = await JwtProbe().probe(
            "https://app.example.com", protected_paths=["/rest/me"],
            primary_auth={"bearer_token": TOKEN}, http_client=client)
    kinds = {f["type"] for f in findings}
    assert any("alg=none" in k for k in kinds)
    assert any("Weak Signing Key" in k for k in kinds)  # key 'secret' is in the wordlist


@pytest.mark.asyncio
async def test_should_not_flag_alg_none_when_server_verifies():
    async with httpx.AsyncClient(transport=httpx.MockTransport(_server(verifies=True))) as client:
        findings = await JwtProbe().probe(
            "https://app.example.com", protected_paths=["/rest/me"],
            primary_auth={"bearer_token": TOKEN}, http_client=client)
    # Weak-key finding still stands (key really is crackable), but alg=none must not.
    assert not any("alg=none" in f["type"] for f in findings)


@pytest.mark.asyncio
async def test_should_find_the_one_route_that_skips_verification():
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if not auth:
            return httpx.Response(401)
        strict = request.url.path == "/rest/me"  # this route checks properly, /api/items does not
        return httpx.Response(200 if auth == TOKEN or not strict else 401, json={"id": 5})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        findings = await JwtProbe().probe(
            "https://app.example.com", protected_paths=["/rest/me", "/api/items"],
            primary_auth={"bearer_token": TOKEN}, http_client=client)
    (none,) = (f for f in findings if "alg=none" in f["type"])
    assert "/api/items" in none["description"]
