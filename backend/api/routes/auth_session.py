"""Browser session endpoints.

The UI posts an API token once; we answer with an HttpOnly cookie naming a
server-side session, so the token is never held by the browser. CLI, CI and
MCP clients skip this and send ``Authorization: Bearer``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from auth import cookies, csrf, session_auth, sessions
from auth.api_auth import (
    Principal,
    hash_token,
    principal_for_digest,
    require_api_auth,
    resolve_token,
    stored_token_doc,
)
from auth.permissions import permissions_of
from auth.switches import mfa_required, ui_token_login
from auth.throttle import SESSION_DEVICE_COOKIE, remember_device, throttled
from services.audit_writer import record_audit

public_router = APIRouter(tags=["auth"])
router = APIRouter(tags=["auth"])


class SessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=16, max_length=512)


def _require_json(request: Request) -> None:
    # A cross-site form or "simple" fetch cannot send this type without a CORS preflight.
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Send application/json")


async def _expiry(token: str, principal: Principal) -> datetime | None:
    """A session never outlives the token it came from; environment tokens don't expire."""
    if principal.kind in ("env_token", "mcp"):
        return None
    doc = await stored_token_doc(token)
    raw = doc.get("expires_at") if doc else None
    return sessions.aware(datetime.fromisoformat(raw)) if raw else None


async def _open_session(payload: SessionRequest, request: Request, principal: Principal) -> str:
    if deps.state.db is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Sessions need the database")
    db = deps.get_system_db()
    if presented := cookies.read_session(request):
        await sessions.revoke(db, sessions.digest(presented), "replaced")
    value = await sessions.create(
        db, method="token", tenant_id=principal.tenant_id, token_hash=hash_token(payload.token),
        expires_at=await _expiry(payload.token, principal),
    )  # fmt: skip
    await record_audit(
        action="auth.signin.succeeded", target_type="api_token", target_id=principal.token_id,
        diff={"method": "token"}, actor_id=principal.user_id or principal.token_id,
        actor_kind=principal.kind, tenant_id=principal.tenant_id,
        ip=request.client.host if request.client else None,
    )  # fmt: skip
    return value


@public_router.post(
    "/auth/session", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(_require_json)]
)
async def create_session(payload: SessionRequest, request: Request, response: Response) -> Response:
    if not ui_token_login():
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Token sign-in is switched off. Use single sign-on.")
    async with throttled(request, payload.token) as attempt:
        principal = await resolve_token(payload.token)
        if principal is None:
            attempt.reject()
    if principal is None:
        # Generic message: never reveal whether a token exists.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    value = await _open_session(payload, request, principal)
    secure = cookies.secure(request)
    cookies.set_session(request, response, value, int(sessions.absolute_timeout().total_seconds()))
    remember_device(request, response, payload.token, secure=secure)
    remember_device(request, response, value, secure=secure, cookie=SESSION_DEVICE_COOKIE)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


async def _sign_out(request: Request, value: str) -> None:
    db = deps.get_system_db()
    live = await sessions.find_live(db, value)
    if live is None:
        return
    # A session that still signs someone in may only be ended by its own page.
    if found := await session_auth.resolve(value, principal_for_digest):
        csrf.check(request, live["csrf_token"])
        principal = found[0]
        await record_audit(
            action="auth.signout", target_type="session", target_id=principal.token_id,
            actor_id=principal.user_id or principal.token_id, actor_kind=principal.kind,
            tenant_id=principal.tenant_id,
        )  # fmt: skip
    await sessions.revoke(db, live["_id"], "signed_out")


@public_router.delete("/auth/session", status_code=status.HTTP_204_NO_CONTENT)
async def delete_session(request: Request, response: Response) -> Response:
    value = cookies.read_session(request)
    if value and deps.state.db is not None:
        await _sign_out(request, value)
    cookies.clear_session(request, response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


async def _user(principal: Principal) -> dict[str, Any] | None:
    if principal.kind != "user":
        return None
    doc = await deps.get_system_db().users.find_one({"_id": principal.user_id})
    return {"id": doc["_id"], "email": doc.get("email"), "name": doc.get("display_name")}


@router.get("/auth/me")
async def whoami(
    request: Request, response: Response, principal: Principal = Depends(require_api_auth)
) -> dict[str, Any]:
    session = getattr(request.state, "session", None)
    response.headers["Cache-Control"] = "no-store"  # carries the CSRF token
    return {
        "authenticated": True,
        "token_id": principal.token_id,
        "kind": principal.kind,
        "tenant_id": principal.tenant_id,
        "role": principal.role.value,
        # null = every repository of the tenant
        "repo_ids": sorted(principal.repo_ids) if principal.restricted else None,
        "permissions": permissions_of(principal),
        "auth_method": session["method"] if session else "bearer",
        "user": await _user(principal),
        "csrf_token": session["csrf_token"] if session else None,
        "session_expires_at": sessions.aware(session["expires_at"]).isoformat() if session else None,
        "mfa": "required_and_verified" if principal.mfa and mfa_required() else "not_checked",
    }
