"""OpenID Connect sign-in (ADR-030). All three routes are reachable without a session."""

from __future__ import annotations

import re
import secrets
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import RedirectResponse

from api import deps
from auth import cookies, sessions
from auth.oidc.claims import Decision, Refused
from auth.oidc.client import ProviderUnavailable
from auth.switches import mfa_required, ui_token_login
from auth.throttle import SESSION_DEVICE_COOKIE, remember_device, throttled
from services.audit_writer import record_audit
from services.signin import sign_in

public_router = APIRouter(tags=["auth"])

# A path on this installation: no scheme, no host, no "//", no control characters.
_NEXT = re.compile(r"/(?!/)[A-Za-z0-9/_\-.?=&%]*")


def _runtime(request: Request) -> Any:
    runtime = getattr(request.app.state, "sso", None)
    if runtime is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Single sign-on is not configured")
    return runtime


def safe_next(value: str | None) -> str:
    return value if value and len(value) <= 500 and _NEXT.fullmatch(value) else "/"


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@public_router.get("/auth/config")
async def auth_config(request: Request) -> dict[str, Any]:
    runtime = getattr(request.app.state, "sso", None)
    if runtime is None:
        sso = {"enabled": False, "name": None, "status": "off"}
    else:
        sso = {
            "enabled": True,
            "name": runtime.settings.display_name,
            "status": await runtime.client.status(),
        }
    return {"sso": sso, "token_login": ui_token_login(), "mfa_required_for_sso": mfa_required()}


async def _count_login(request: Request, throttle: Any) -> None:
    if throttle is None:
        return
    async with throttle.attempt(_ip(request) or "unknown", secrets.token_hex(16)) as attempt:
        attempt.reject()  # every start counts, not only failed ones


@public_router.get("/auth/oidc/login")
async def oidc_login(request: Request, next: str | None = None) -> RedirectResponse:  # noqa: A002
    runtime = _runtime(request)
    await _count_login(request, runtime.login_throttle)
    request.session["next"] = safe_next(next)
    # The Strict session cookie is not sent on the way back, so remember it now.
    if presented := cookies.read_session(request):
        request.session["replaces"] = sessions.digest(presented)
    try:
        return await runtime.client.redirect(request)
    except ProviderUnavailable as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "The sign-in provider cannot be reached"
        ) from exc


def _back(runtime: Any, path: str) -> RedirectResponse:
    response = RedirectResponse(f"{runtime.settings.public_url}{path}", status_code=303)
    response.headers["Cache-Control"] = "no-store"
    return response


def _failed(runtime: Any, code: str) -> RedirectResponse:
    return _back(runtime, f"/?{urlencode({'signin_error': code})}")


async def _audit_refusal(request: Request, exc: Refused) -> None:
    await record_audit(
        action="auth.signin.refused", target_type="session", target_id=exc.code,
        diff={"code": exc.code, "sub": exc.subject}, actor_id="anonymous", actor_kind="anonymous",
        tenant_id=exc.tenant_id or "default", ip=_ip(request),
    )  # fmt: skip


async def _start_session(
    request: Request, runtime: Any, user: dict[str, Any], decision: Decision
) -> RedirectResponse:
    """A new id every time: whatever the browser presented before stops working."""
    db = deps.get_system_db()
    if old := request.session.get("replaces"):
        await sessions.revoke(db, old, "replaced")
    value = await sessions.create(
        db, method="sso", tenant_id=user["tenant_id"], user_id=user["_id"], mfa_verified=decision.mfa_verified
    )
    await record_audit(
        action="auth.signin.succeeded", target_type="user", target_id=user["_id"], diff={"method": "sso"},
        actor_id=user["_id"], actor_kind="user", tenant_id=user["tenant_id"], ip=_ip(request),
    )  # fmt: skip
    response = _back(runtime, safe_next(request.session.get("next")))
    max_age = int(sessions.absolute_timeout().total_seconds())
    cookies.set_session(request, response, value, max_age)
    remember_device(request, response, value, secure=cookies.secure(request), cookie=SESSION_DEVICE_COOKIE)
    request.session.clear()
    return response


async def _complete(request: Request, runtime: Any) -> RedirectResponse:
    async with throttled(request, request.url.query) as attempt:
        try:
            claims = await runtime.client.claims(request)
            user, decision = await sign_in(deps.get_system_db(), runtime.settings, claims)
        except Refused as exc:
            attempt.reject()
            await _audit_refusal(request, exc)
            return _failed(runtime, exc.code)
    return await _start_session(request, runtime, user, decision)


@public_router.get("/auth/oidc/callback")
async def oidc_callback(request: Request) -> RedirectResponse:
    runtime = _runtime(request)
    try:
        return await _complete(request, runtime)
    except HTTPException as exc:
        if exc.status_code != status.HTTP_429_TOO_MANY_REQUESTS:
            raise
        return _failed(runtime, "rate_limited")
