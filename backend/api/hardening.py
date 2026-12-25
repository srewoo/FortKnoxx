"""What every API response and the app itself expose to the network."""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, Request
from starlette.datastructures import MutableHeaders
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from auth.throttle import AuthThrottle, configured_limit

DOCS_ENV = "FORTKNOXX_API_DOCS"
_DOCS_PATHS = frozenset({"/docs", "/redoc", "/docs/oauth2-redirect"})
_BASE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
_HSTS = "max-age=31536000; includeSubDomains"
_API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
# The HTML report is one self-contained page with inline filtering; the sandbox
# keeps that script away from the API's origin and session cookie.
_REPORT_CSP = f"{_API_CSP}; style-src 'unsafe-inline'; script-src 'unsafe-inline'; sandbox allow-scripts"


def docs_enabled() -> bool:
    return os.environ.get(DOCS_ENV, "").lower() == "true"


def docs_kwargs() -> dict[str, Any]:
    """FastAPI arguments: the schema and docs map the whole API, so off by default."""
    if docs_enabled():
        return {}
    return {"docs_url": None, "redoc_url": None, "openapi_url": None}


def _security_headers(scope: Scope, content_type: str) -> dict[str, str]:
    headers = dict(_BASE_HEADERS)
    forwarded = dict(scope.get("headers") or []).get(b"x-forwarded-proto", b"")
    # Trusting the header is safe: browsers ignore HSTS received over plain http.
    if scope.get("scheme") == "https" or forwarded.split(b",")[0].strip() == b"https":
        headers["Strict-Transport-Security"] = _HSTS
    # Swagger and ReDoc load from a CDN; only reachable when a developer enables them.
    if not (docs_enabled() and scope.get("path") in _DOCS_PATHS):
        headers["Content-Security-Policy"] = _REPORT_CSP if content_type.startswith("text/html") else _API_CSP
    return headers


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def add(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.update(_security_headers(scope, headers.get("content-type", "")))
            await send(message)

        await self.app(scope, receive, add)


async def _unhandled_error(request: Request, exc: Exception) -> PlainTextResponse:
    # Starlette answers these outside all middleware, and still logs and re-raises.
    return PlainTextResponse(
        "Internal Server Error", status_code=500, headers=_security_headers(request.scope, "")
    )


def install_hardening(app: FastAPI) -> None:
    """Error answers that leak nothing, and the budget for rejected credentials."""
    app.add_exception_handler(Exception, _unhandled_error)
    app.state.auth_throttle = AuthThrottle(limit) if (limit := configured_limit()) else None


def add_security_headers(app: FastAPI) -> None:
    """Call last, so it wraps every other middleware and its answers."""
    app.add_middleware(SecurityHeadersMiddleware)
