"""API authentication for every non-public FortKnoxx endpoint.

Model: long-lived API tokens (like SonarQube / DefectDojo tokens), compared
in constant time against SHA-256 hashes. The browser UI exchanges a token
once for an ``HttpOnly; Secure; SameSite=Strict`` session cookie so the
token never lives in JS-readable storage.

Configuration (env):
  FORTKNOXX_API_TOKEN_HASHES  comma-separated sha256 hex digests of tokens
  FORTKNOXX_API_TOKENS        comma-separated plaintext tokens (dev only)
  FORTKNOXX_PAT               MCP personal access token (written by onboarding)
  FORTKNOXX_AUTH_DISABLED     "true" to disable auth (local demo only; loud)

If neither token variable is set, a random admin token is generated once
into ``backend/.fortknoxx_admin_token`` (mode 0600). The server never runs
open by accident, and the secret itself is never written to logs.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from fastapi import HTTPException, Request, status

logger = logging.getLogger(__name__)

SESSION_COOKIE = "fk_session"
# FORTKNOXX_STATE_DIR lets a read-only container keep the generated token on a volume.
TOKEN_FILE = (
    Path(os.environ["FORTKNOXX_STATE_DIR"]) if os.environ.get("FORTKNOXX_STATE_DIR") else Path(__file__).resolve().parents[1]
) / ".fortknoxx_admin_token"


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Principal:
    """Who is calling. ``token_id`` is a non-reversible handle safe to log."""

    token_id: str
    kind: str = "api_token"


def _split(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def _load_or_create_token_file() -> str:
    if TOKEN_FILE.is_file():
        return TOKEN_FILE.read_text().strip()
    token = secrets.token_urlsafe(32)
    fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(token + "\n")
    logger.warning("No API token configured; generated an admin token at %s (mode 0600)", TOKEN_FILE)
    return token


@lru_cache(maxsize=1)
def configured_token_hashes() -> frozenset[str]:
    hashes = {h.lower() for h in _split(os.environ.get("FORTKNOXX_API_TOKEN_HASHES"))}
    hashes |= {hash_token(t) for t in _split(os.environ.get("FORTKNOXX_API_TOKENS"))}
    # The onboarding wizard writes FORTKNOXX_PAT for the MCP server into the
    # same .env; accept it so MCP clients authenticate without extra setup.
    hashes |= {hash_token(t) for t in _split(os.environ.get("FORTKNOXX_PAT"))}
    if not hashes:
        hashes.add(hash_token(_load_or_create_token_file()))
    return frozenset(hashes)


def auth_disabled() -> bool:
    return os.environ.get("FORTKNOXX_AUTH_DISABLED", "").strip().lower() == "true"


def verify_token(token: str | None) -> Principal | None:
    """Constant-time check of ``token`` against every configured hash."""
    if not token or len(token) > 512:
        return None
    candidate = hash_token(token)
    match = False
    for known in configured_token_hashes():
        # No early exit: timing must not reveal which/how many hashes exist.
        match |= hmac.compare_digest(candidate, known)
    return Principal(token_id=candidate[:12]) if match else None


def _extract_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() == "bearer" and value:
        return value.strip()
    return request.cookies.get(SESSION_COOKIE)


async def require_api_auth(request: Request) -> Principal:
    """FastAPI dependency: 401 unless a valid token or session cookie is sent."""
    if auth_disabled():
        return Principal(token_id="auth-disabled", kind="disabled")  # noqa: S106 - a label, not a secret
    principal = verify_token(_extract_token(request))
    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    request.state.principal = principal
    return principal
