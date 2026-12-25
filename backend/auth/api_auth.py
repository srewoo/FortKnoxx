"""API authentication for every non-public FortKnoxx endpoint.

Model: long-lived API tokens (like SonarQube / DefectDojo tokens), compared
in constant time against SHA-256 hashes. The browser UI exchanges a token
once for an ``HttpOnly; Secure; SameSite=Strict`` session cookie so the
token never lives in JS-readable storage.

Configuration (env):
  FORTKNOXX_API_TOKEN_HASHES  comma-separated sha256 hex digests of tokens
  FORTKNOXX_API_TOKENS        comma-separated plaintext tokens (dev only)
  FORTKNOXX_PAT               MCP personal access token (written by onboarding);
                              an agent token: it can never approve, accept risk
                              or read secrets (auth/permissions.py)
  FORTKNOXX_AUTH_DISABLED     "true" to disable auth (local demo only; loud)

These environment tokens belong to the ``default`` tenant with the admin
role. Tokens created through ``POST /api/tokens`` live in Mongo with their
own tenant, role, repository list, scopes and expiry.

If no admin token is configured, a random one is generated once
into ``backend/.fortknoxx_admin_token`` (mode 0600). The server never runs
open by accident, and the secret itself is never written to logs.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, status

from .models import UserRole
from .principal import DEFAULT_TENANT, Principal
from .throttle import throttled

logger = logging.getLogger(__name__)

SESSION_COOKIE = "fk_session"
# FORTKNOXX_STATE_DIR lets a read-only container keep the generated token on a volume.
TOKEN_FILE = (
    Path(os.environ["FORTKNOXX_STATE_DIR"]) if os.environ.get("FORTKNOXX_STATE_DIR") else Path(__file__).resolve().parents[1]
) / ".fortknoxx_admin_token"


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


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


def _agent_hashes() -> frozenset[str]:
    # The onboarding wizard writes FORTKNOXX_PAT for the MCP server into the
    # same .env; accept it so MCP clients authenticate without extra setup.
    return frozenset(hash_token(t) for t in _split(os.environ.get("FORTKNOXX_PAT")))


@lru_cache(maxsize=1)
def configured_token_hashes() -> frozenset[str]:
    """Every environment token, admin and agent."""
    hashes = {h.lower() for h in _split(os.environ.get("FORTKNOXX_API_TOKEN_HASHES"))}
    hashes |= {hash_token(t) for t in _split(os.environ.get("FORTKNOXX_API_TOKENS"))}
    if not hashes:
        # An agent token alone is not enough: somebody has to administer this.
        hashes.add(hash_token(_load_or_create_token_file()))
    return frozenset(hashes | _agent_hashes())


def auth_disabled() -> bool:
    return os.environ.get("FORTKNOXX_AUTH_DISABLED", "").strip().lower() == "true"


def verify_token(token: str | None) -> Principal | None:
    """Constant-time check of ``token`` against every environment token."""
    if not token or len(token) > 512:
        return None
    candidate = hash_token(token)
    match = agent = False
    for known in configured_token_hashes():
        # No early exit: timing must not reveal which/how many hashes exist.
        match |= hmac.compare_digest(candidate, known)
    if not match:
        return None
    for known in _agent_hashes():
        agent |= hmac.compare_digest(candidate, known)
    admin_hashes = {hash_token(t) for t in _split(os.environ.get("FORTKNOXX_API_TOKENS"))}
    admin_hashes |= {h.lower() for h in _split(os.environ.get("FORTKNOXX_API_TOKEN_HASHES"))}
    if agent and candidate not in admin_hashes:
        return Principal(token_id=candidate[:12], kind="mcp", role=UserRole.SECURITY_LEAD)
    return Principal(token_id=candidate[:12], kind="env_token", role=UserRole.ADMIN)


def _expired(value: object, now: datetime) -> bool:
    if value is None:
        return False
    when = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    return (when if when.tzinfo else when.replace(tzinfo=UTC)) <= now


async def _tenant_active(db, tenant_id: str) -> bool:
    if tenant_id == DEFAULT_TENANT:
        return True
    tenant = await db.tenants.find_one({"_id": tenant_id}, {"active": 1})
    return bool(tenant and tenant.get("active"))


async def stored_token_doc(token: str | None) -> dict[str, Any] | None:
    """The unexpired, unrevoked token issued by this API, or None (looked up by hash)."""
    from api import deps

    if not token or len(token) > 512 or deps.state.db is None:
        return None
    db = deps.get_system_db()
    doc = await db.api_tokens.find_one({"token_hash": hash_token(token)})
    if not doc or doc.get("revoked_at") or _expired(doc.get("expires_at"), datetime.now(UTC)):
        return None
    if not await _tenant_active(db, doc["tenant_id"]):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Tenant is not active")
    return doc


async def verify_stored_token(token: str | None) -> Principal | None:
    doc = await stored_token_doc(token)
    if doc is None or doc.get("kind") == "runner":  # runner secrets only enroll runners
        return None
    return Principal(
        token_id=doc["_id"],
        kind=doc.get("kind", "api_token"),
        tenant_id=doc["tenant_id"],
        role=UserRole(doc["role"]),
        repo_ids=frozenset(doc.get("repo_ids") or ()),
        scopes=frozenset(doc.get("scopes") or ()),
        user_id=doc.get("user_id"),
    )


async def resolve_token(token: str | None) -> Principal | None:
    return verify_token(token) or await verify_stored_token(token)


def _extract_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() == "bearer" and value:
        return value.strip()
    return request.cookies.get(SESSION_COOKIE)


async def require_api_auth(request: Request) -> Principal:
    """FastAPI dependency: 401 unless a valid token or session cookie is sent."""
    known = getattr(request.state, "principal", None)
    if known is not None:
        return known
    if auth_disabled():
        principal = Principal(token_id="auth-disabled", kind="disabled", role=UserRole.ADMIN)  # noqa: S106
        request.state.principal = principal
        return principal
    principal = None
    if token := _extract_token(request):
        async with throttled(request, token) as attempt:
            principal = await resolve_token(token)
            if principal is None:
                attempt.reject()
    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    request.state.principal = principal
    return principal
