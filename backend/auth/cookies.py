"""The session cookie's name and flags."""

from __future__ import annotations

import os

from fastapi import Request, Response

from .switches import sso_configured

PLAIN_NAME = "fk_session"
# The prefix makes the browser refuse a cookie planted by a subdomain or over http.
HOST_NAME = "__Host-fk_session"


def secure(request: Request) -> bool:
    # Secure by default; plain-http localhost dev opts out explicitly.
    if os.environ.get("FORTKNOXX_INSECURE_COOKIES", "").lower() == "true":
        return False
    if request.url.scheme == "https" or os.environ.get("ENVIRONMENT", "").lower() == "production":
        return True
    # A TLS proxy can hide https from us. Only with SSO, where the public URL is what the
    # browser uses: elsewhere it may name another address and the cookie would be lost.
    return sso_configured() and os.environ.get("FORTKNOXX_PUBLIC_URL", "").startswith("https://")


def _name_and_path(request: Request) -> tuple[str, str]:
    return (HOST_NAME, "/") if secure(request) else (PLAIN_NAME, "/api")


def read_session(request: Request) -> str | None:
    return request.cookies.get(_name_and_path(request)[0])


def set_session(request: Request, response: Response, value: str, max_age: int) -> None:
    name, path = _name_and_path(request)
    response.set_cookie(
        name, value, max_age=max_age, path=path, httponly=True, secure=secure(request), samesite="strict"
    )


def clear_session(request: Request, response: Response) -> None:
    name, path = _name_and_path(request)
    response.delete_cookie(name, path=path, httponly=True, secure=secure(request), samesite="strict")
    if name != PLAIN_NAME:  # left by a version that kept the token in the cookie
        response.delete_cookie(PLAIN_NAME, path="/api")
