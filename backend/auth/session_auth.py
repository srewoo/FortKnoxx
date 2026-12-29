"""Turn a session cookie into a caller, re-checking the user or token every time."""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Any

from . import sessions
from .models import UserRole
from .principal import DEFAULT_TENANT, Principal
from .switches import mfa_required, sso_configured, ui_token_login

ByDigest = Callable[[str], Awaitable[Principal | None]]


async def _user_principal(db: Any, session: dict[str, Any]) -> Principal | None:
    if not sso_configured():
        return None  # switching SSO off ends the sessions it created
    user = await db.users.find_one({"_id": session["user_id"]})
    if not user or user.get("disabled_at") or not user.get("role"):
        return None
    issuer = os.environ.get("FORTKNOXX_OIDC_ISSUER", "").strip()
    if user["issuer"] != issuer or user["tenant_id"] != session["tenant_id"]:
        return None
    if user["tenant_id"] != DEFAULT_TENANT:
        tenant = await db.tenants.find_one({"_id": user["tenant_id"]}, {"active": 1})
        if not tenant or not tenant.get("active"):
            return None
    verified = bool(session.get("mfa_verified"))
    if mfa_required() and not verified:
        return None
    return Principal(
        token_id=user["_id"], kind="user", tenant_id=user["tenant_id"], role=UserRole(user["role"]),
        repo_ids=frozenset(user.get("repo_ids") or ()), user_id=user["_id"], mfa=verified,
    )  # fmt: skip


async def resolve(value: str, by_digest: ByDigest) -> tuple[Principal, dict[str, Any]] | None:
    from api import deps

    if deps.state.db is None:
        return None
    db = deps.get_system_db()
    session = await sessions.find_live(db, value)
    if session is None:
        return None
    if session["method"] == "sso":
        principal = await _user_principal(db, session)
    else:
        principal = await by_digest(session["token_hash"]) if ui_token_login() else None
    if principal is None:
        return None
    return replace(principal, session_id=session["_id"]), session
