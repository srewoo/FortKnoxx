"""The real authentication code behind a few stand-in routes, for the tests of it."""

from __future__ import annotations

import pytest
from fastapi import Depends, FastAPI
from fastapi.responses import HTMLResponse
from fastapi.testclient import TestClient

from api import deps
from api.hardening import add_security_headers, docs_kwargs, install_hardening
from api.routes import auth_session, runners
from auth import api_auth
from tests.api.memdb import MemDB

GOOD = "good-token-0123456789"
PROTECTED = "/api/things"


class _NoRunners:
    class runners:  # noqa: N801 - mirrors the Mongo collection name
        @staticmethod
        async def find_one(*_args, **_kwargs):
            return None


def build_app() -> FastAPI:
    """The real authentication code behind a few stand-in routes."""
    app = FastAPI(**docs_kwargs())
    app.include_router(auth_session.public_router, prefix="/api")
    app.include_router(auth_session.router, prefix="/api")
    app.include_router(runners.router, prefix="/api")
    app.dependency_overrides[deps.get_system_db] = _NoRunners

    @app.get(PROTECTED, dependencies=[Depends(api_auth.require_api_auth)])
    async def things() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/api/report")
    async def report() -> HTMLResponse:
        return HTMLResponse("<p>x</p>")

    @app.get("/api/boom")
    async def boom() -> None:
        raise RuntimeError("secret detail")

    install_hardening(app)
    add_security_headers(app)
    return app


def from_address(app, address: str):
    """The same app, reached from another network address."""

    async def call(scope, receive, send):
        await app({**scope, "client": (address, 1)}, receive, send)

    return call


def client_for(app=None, **kwargs) -> TestClient:
    return TestClient(app or build_app(), raise_server_exceptions=False, **kwargs)


@pytest.fixture(autouse=True)
def auth_defaults(monkeypatch):
    for name in (
        "FORTKNOXX_API_DOCS",
        "FORTKNOXX_AUTH_RATE_LIMIT",
        "FORTKNOXX_AUTH_DISABLED",
        "FORTKNOXX_API_TOKEN_HASHES",
        "FORTKNOXX_PAT",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FORTKNOXX_API_TOKENS", GOOD)
    # Signing in stores a session, so there has to be somewhere to store it.
    monkeypatch.setattr(deps.state, "db", MemDB(), raising=False)
    api_auth.configured_token_hashes.cache_clear()
    yield
    api_auth.configured_token_hashes.cache_clear()


def login(client: TestClient, token: str, path: str = "/api/auth/session") -> int:
    return client.post(path, json={"token": token}).status_code


def guess(n: int) -> str:
    return f"guess-number-{n:010d}"


def get(client: TestClient, token: str, path: str = PROTECTED) -> int:
    return client.get(path, headers={"Authorization": f"Bearer {token}"}).status_code


def block(client: TestClient) -> None:
    for n in range(10):
        get(client, guess(n))
    assert get(client, guess(10)) == 429
