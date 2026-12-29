"""Attach SSO to the application: its settings, and the cookie that carries one sign-in."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from starlette.types import ASGIApp, Receive, Scope, Send

from auth.oidc import OidcSettings, load_settings
from auth.oidc.client import OidcClient
from auth.oidc.state_cache import MongoStateCache
from auth.throttle import AuthThrottle, configured_limit

logger = logging.getLogger(__name__)

TRANSACTION_PATH = "/api/auth/oidc"
TRANSACTION_COOKIE = "fk_oidc_tx"
_LOGINS_PER_MINUTE = 120


@dataclass
class SsoRuntime:
    settings: OidcSettings
    client: OidcClient
    cookie_key: str
    login_throttle: AuthThrottle | None


def build_runtime(settings: OidcSettings, transport: httpx.AsyncBaseTransport | None = None) -> SsoRuntime:
    from api import deps

    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"oidc-tx")
    return SsoRuntime(
        settings=settings,
        client=OidcClient(settings, MongoStateCache(deps.get_system_db), transport),
        cookie_key=derived.derive(settings.master_key.encode()).hex(),
        login_throttle=AuthThrottle(_LOGINS_PER_MINUTE) if configured_limit() else None,
    )


class SsoTransactionMiddleware:
    """Starlette's signed cookie, only on the sign-in paths and only while SSO is on."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        app = self.app
        if scope["type"] == "http" and scope["path"].startswith(TRANSACTION_PATH):
            runtime: SsoRuntime | None = getattr(scope["app"].state, "sso", None)
            if runtime:
                # Lax, not Strict: the provider's redirect back is a cross-site navigation.
                app = SessionMiddleware(
                    app, secret_key=runtime.cookie_key, session_cookie=TRANSACTION_COOKIE,
                    path=TRANSACTION_PATH, max_age=600, same_site="lax",
                    https_only=runtime.settings.redirect_uri.startswith("https://"),
                )  # fmt: skip
        await app(scope, receive, send)


def install_sso(app: FastAPI, env: dict[str, str] | None = None) -> None:
    """Raises on settings that cannot work: a half-configured sign-in must stop the boot."""
    settings = load_settings(dict(os.environ) if env is None else env)
    app.state.sso = build_runtime(settings) if settings else None
    app.add_middleware(SsoTransactionMiddleware)
    if settings and settings.bootstrap:
        logger.warning("sso: FORTKNOXX_OIDC_BOOTSTRAP_ADMINS is set; remove it once group mapping works")
    if (
        settings
        and settings.mfa != "off"
        and os.environ.get("FORTKNOXX_UI_TOKEN_LOGIN", "").lower() == "true"
    ):
        logger.warning("sso: MFA is required, but FORTKNOXX_UI_TOKEN_LOGIN=true lets a token skip it")


async def check_sso_startup(app: FastAPI, db: Any) -> None:
    from services.identity_indexes import ensure_identity_indexes
    from services.users import check_startup

    await ensure_identity_indexes(db)
    runtime: SsoRuntime | None = getattr(app.state, "sso", None)
    try:
        await check_startup(db, runtime.settings if runtime else None)
    except ValueError as exc:
        logger.critical("sso: %s", exc)
        raise SystemExit(1) from exc
