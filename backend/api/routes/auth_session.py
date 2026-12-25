"""Browser session endpoints.

The UI posts the API token once; we answer with an HttpOnly cookie so the
token is never held in JS-readable storage (localStorage/sessionStorage).
CLI, CI and MCP clients skip this and send ``Authorization: Bearer``.
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from auth.api_auth import SESSION_COOKIE, Principal, require_api_auth, resolve_token
from auth.permissions import permissions_of
from auth.throttle import remember_device, throttled

public_router = APIRouter(tags=["auth"])
router = APIRouter(tags=["auth"])

_SESSION_MAX_AGE = 8 * 3600


class SessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=16, max_length=512)


def _cookie_secure(request: Request) -> bool:
    # Secure by default; plain-http localhost dev opts out explicitly.
    if os.environ.get("FORTKNOXX_INSECURE_COOKIES", "").lower() == "true":
        return False
    return request.url.scheme == "https" or os.environ.get("ENVIRONMENT", "").lower() == "production"


@public_router.post("/auth/session", status_code=status.HTTP_204_NO_CONTENT)
async def create_session(payload: SessionRequest, request: Request, response: Response) -> Response:
    async with throttled(request, payload.token) as attempt:
        principal = await resolve_token(payload.token)
        if principal is None:
            attempt.reject()
    if principal is None:
        # Generic message: never reveal whether a token exists.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    response.set_cookie(
        SESSION_COOKIE,
        payload.token,
        max_age=_SESSION_MAX_AGE,
        httponly=True,
        secure=_cookie_secure(request),
        samesite="strict",
        path="/api",
    )
    remember_device(request, response, payload.token, secure=_cookie_secure(request))
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@public_router.delete("/auth/session", status_code=status.HTTP_204_NO_CONTENT)
async def delete_session(response: Response) -> Response:
    response.delete_cookie(SESSION_COOKIE, path="/api")
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/auth/me")
async def whoami(principal: Principal = Depends(require_api_auth)) -> dict[str, Any]:
    return {
        "authenticated": True,
        "token_id": principal.token_id,
        "kind": principal.kind,
        "tenant_id": principal.tenant_id,
        "role": principal.role.value,
        # null = every repository of the tenant
        "repo_ids": sorted(principal.repo_ids) if principal.restricted else None,
        "permissions": permissions_of(principal),
    }
