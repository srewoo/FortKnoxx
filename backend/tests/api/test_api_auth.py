"""API authentication: default-deny on every /api route of the real app."""

from __future__ import annotations

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from api import deps
from auth import api_auth
from tests.api.memdb import MemDB

TOKEN = "unit-test-token-0123456789abcdef"
PUBLIC_PATHS = {"/api/", "/api/health", "/api/live", "/api/ready", "/api/auth/session"}
# What the sign-in page needs before anyone is signed in.
PUBLIC_PATHS |= {"/api/auth/config", "/api/auth/oidc/login", "/api/auth/oidc/callback"}
# per-runner tokens and webhook secrets, tested separately
PUBLIC_PREFIXES = ("/api/runners/", "/api/hooks/")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_API_TOKENS", TOKEN)
    monkeypatch.delenv("FORTKNOXX_AUTH_DISABLED", raising=False)
    api_auth.configured_token_hashes.cache_clear()
    import server

    # No lifespan: auth is decided before any handler touches the DB.
    yield TestClient(server.app)
    api_auth.configured_token_hashes.cache_clear()


def _protected_routes():
    import server

    for route in server.app.routes:
        if not isinstance(route, APIRoute) or not route.path.startswith("/api"):
            continue
        if route.path in PUBLIC_PATHS or route.path.startswith(PUBLIC_PREFIXES):
            continue
        yield route


def test_should_require_auth_on_every_non_public_api_route(client):
    checked = 0
    for route in _protected_routes():
        path = route.path.replace("{", "").replace("}", "")
        for method in route.methods - {"HEAD", "OPTIONS"}:
            resp = client.request(method, path)
            assert resp.status_code == 401, f"{method} {route.path} is reachable without auth ({resp.status_code})"
            checked += 1
    assert checked > 50  # guards against the route walk silently matching nothing


def test_should_keep_liveness_probe_public(client):
    import server

    # No Mongo in unit tests -> health may 500/503, but it must never be 401.
    lenient = TestClient(server.app, raise_server_exceptions=False)
    assert lenient.get("/api/health").status_code != 401


def test_should_reject_wrong_bearer_token(client):
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer wrong-token"}).status_code == 401


def test_should_accept_valid_bearer_token(client):
    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {TOKEN}"})
    assert resp.status_code == 200
    assert TOKEN not in resp.text  # identity handle is a hash prefix, never the secret


def test_should_issue_httponly_strict_cookie_and_accept_it(client, monkeypatch):
    monkeypatch.setattr(deps.state, "db", MemDB(), raising=False)
    resp = client.post("/api/auth/session", json={"token": TOKEN})
    assert resp.status_code == 204
    cookie = resp.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert TOKEN not in cookie  # an opaque session id, never the token itself
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert client.delete("/api/auth/session").status_code == 403  # no CSRF token
    signed_out = client.delete("/api/auth/session", headers={"X-CSRF-Token": me.json()["csrf_token"]})
    assert signed_out.status_code == 204
    client.cookies.clear()
    assert client.get("/api/auth/me").status_code == 401


def test_should_give_generic_error_on_bad_session_token(client):
    resp = client.post("/api/auth/session", json={"token": "x" * 20})
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid credentials"


def test_should_refuse_wildcard_cors_with_credentials(monkeypatch):
    import server

    monkeypatch.setenv("CORS_ORIGINS", "*")
    assert "*" not in server._cors_origins()


def test_should_generate_private_token_file_when_none_configured(monkeypatch, tmp_path):
    monkeypatch.delenv("FORTKNOXX_API_TOKENS", raising=False)
    monkeypatch.delenv("FORTKNOXX_API_TOKEN_HASHES", raising=False)
    monkeypatch.delenv("FORTKNOXX_PAT", raising=False)
    monkeypatch.setattr(api_auth, "TOKEN_FILE", tmp_path / "tok")
    api_auth.configured_token_hashes.cache_clear()
    try:
        hashes = api_auth.configured_token_hashes()
        token = (tmp_path / "tok").read_text().strip()
        assert api_auth.hash_token(token) in hashes
        assert (tmp_path / "tok").stat().st_mode & 0o077 == 0
    finally:
        api_auth.configured_token_hashes.cache_clear()


def test_should_accept_onboarding_mcp_pat(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_API_TOKENS", raising=False)
    monkeypatch.setenv("FORTKNOXX_PAT", "fk_pat_unit_test_value_123456")
    api_auth.configured_token_hashes.cache_clear()
    try:
        assert api_auth.verify_token("fk_pat_unit_test_value_123456") is not None
        assert api_auth.verify_token("fk_pat_wrong") is None
    finally:
        api_auth.configured_token_hashes.cache_clear()


def test_should_serve_api_v1_alias_with_the_same_auth(client):
    assert client.get("/api/v1/auth/me").status_code == 401
    resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {TOKEN}"})
    assert resp.status_code == 200


def test_should_keep_readiness_and_liveness_public_and_generic(client):
    import server

    lenient = TestClient(server.app, raise_server_exceptions=False)
    assert lenient.get("/api/live").json() == {"status": "alive"}
    ready = lenient.get("/api/v1/ready")
    assert ready.status_code in {200, 503}
    assert "Traceback" not in ready.text and "Exception" not in ready.text
