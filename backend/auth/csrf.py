"""Synchronizer token for changes made with the session cookie (OWASP CSRF cheat sheet)."""

from __future__ import annotations

import hmac

from fastapi import HTTPException, Request, status

HEADER = "x-csrf-token"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def check(request: Request, expected: str) -> None:
    """403 unless a state-changing request carries the session's own token."""
    if request.method in _SAFE_METHODS:
        return
    sent = request.headers.get(HEADER, "")
    if not expected or not hmac.compare_digest(sent.encode("utf-8", "replace"), expected.encode()):
        raise HTTPException(status.HTTP_403_FORBIDDEN, {"code": "csrf"})
