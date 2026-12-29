"""The real application with SSO pointed at the in-process provider."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from api import deps
from auth import api_auth
from auth.oidc import load_settings
from auth.oidc.http_library import http
from tests.api.memdb import MemDB
from tests.identity.fake_idp import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeIdp

BASE = "https://fortknoxx.test"
ENV_ADMIN = "env-admin-token-0123456789abcdef"
ROLE_MAP = [
    {"value": "appsec", "role": "admin"},
    {"value": "leads", "role": "security_lead"},
    {"value": "devs", "role": "developer"},
    {"value": "acme-devs", "role": "developer", "tenant": "acme"},
    {"value": "acme-admins", "role": "admin", "tenant": "acme"},
    {"value": "ghost", "role": "admin", "tenant": "no-such-tenant"},
]
_SETTINGS = (
    "OIDC_ISSUER OIDC_CLIENT_ID OIDC_CLIENT_SECRET OIDC_CLIENT_SECRET_FILE OIDC_REDIRECT_URI OIDC_SCOPES "
    "OIDC_ROLE_CLAIM OIDC_ROLE_MAP OIDC_BOOTSTRAP_ADMINS OIDC_REQUIRE_MFA OIDC_MFA_AMR OIDC_ACR_VALUES "
    "UI_TOKEN_LOGIN ENV_TOKENS PUBLIC_URL INSECURE_COOKIES AUTH_DISABLED PAT APPROVER_TOKEN_IDS "
    "TOKEN_OWNER_STALE_DAYS SESSION_IDLE_MINUTES SESSION_ABSOLUTE_HOURS AUTH_RATE_LIMIT OIDC_DISPLAY_NAME"
).split()


def sso_env(**extra: str) -> dict[str, str]:
    env = {
        "OIDC_ISSUER": ISSUER, "OIDC_CLIENT_ID": CLIENT_ID, "OIDC_CLIENT_SECRET": CLIENT_SECRET,
        "OIDC_REDIRECT_URI": f"{BASE}/api/auth/oidc/callback", "PUBLIC_URL": BASE,
        "OIDC_ROLE_MAP": json.dumps(ROLE_MAP), **extra,
    }  # fmt: skip
    return {f"FORTKNOXX_{k}": v for k, v in env.items()} | {
        "ENCRYPTION_MASTER_KEY": "k" * 44,
        "FORTKNOXX_EXPERIMENTAL": "sso",
    }


class World:
    """One installation: database, provider, and as many browsers as a test needs."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.monkeypatch = monkeypatch
        for name in _SETTINGS:
            monkeypatch.delenv(f"FORTKNOXX_{name}", raising=False)
        monkeypatch.delenv("FORTKNOXX_API_TOKEN_HASHES", raising=False)
        monkeypatch.setenv("FORTKNOXX_API_TOKENS", ENV_ADMIN)
        api_auth.configured_token_hashes.cache_clear()
        self.db, self.idp = MemDB(), FakeIdp()
        self.db.tenants.docs += [{"_id": t, "active": True} for t in ("default", "acme")]
        for n, tenant in ((1, "acme"), (2, "acme"), (3, "default")):
            self.db.repositories.docs.append({"id": f"repo-{n}", "tenant_id": tenant, "name": f"r{n}"})
        monkeypatch.setattr(deps.state, "db", self.db)

    def configure(self, **extra: str) -> None:
        from api.sso_setup import build_runtime
        from server import app

        env = sso_env(**extra)
        for key, value in env.items():
            self.monkeypatch.setenv(key, value)
        runtime = build_runtime(load_settings(env), transport=http.ASGITransport(app=self.idp.app))
        self.monkeypatch.setattr(app.state, "sso", runtime, raising=False)
        self.monkeypatch.setattr(app.state, "auth_throttle", None, raising=False)

    def browser(self) -> TestClient:
        from server import app

        return TestClient(app, base_url=BASE, raise_server_exceptions=False, follow_redirects=False)

    def start(self, browser: TestClient, next_path: str | None = None) -> str:
        """Press "Sign in": the callback URL the provider will send the browser to."""
        params = {} if next_path is None else {"next": next_path}
        response = browser.get("/api/auth/oidc/login", params=params)
        assert response.status_code == 302, response.text
        return self.idp.authorize(response.headers["location"])

    def finish(self, browser: TestClient, callback: str) -> Any:
        parts = urlsplit(callback)
        return browser.get(f"{parts.path}?{parts.query}")

    def sign_in(self, browser: TestClient | None = None, **claims: Any) -> TestClient:
        browser = browser or self.browser()
        self.idp.claims.update(claims)
        response = self.finish(browser, self.start(browser))
        assert (
            response.status_code == 303 and "signin_error" not in response.headers["location"]
        ), response.headers.get("location")
        me = browser.get("/api/auth/me").json()
        browser.headers["X-CSRF-Token"] = me["csrf_token"]
        return browser

    def actions(self) -> list[str]:
        return [row["action"] for row in self.db.audit_log.docs]

    def user(self, subject: str) -> dict[str, Any]:
        return next(u for u in self.db.users.docs if u["subject"] == subject)


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch):
    w = World(monkeypatch)
    w.configure()
    yield w
    api_auth.configured_token_hashes.cache_clear()


def signin_error(response: httpx.Response) -> str | None:
    from urllib.parse import parse_qs

    assert response.status_code == 303, (response.status_code, response.text)
    return parse_qs(urlsplit(response.headers["location"]).query).get("signin_error", [None])[0]
