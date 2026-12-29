"""A user's own token works only while its owner could still issue it."""

from __future__ import annotations

import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

from .models import UserRole
from .permissions import role_covers
from .principal import TENANT_WIDE_ROLES, Principal
from .sessions import aware


def _stale_after() -> timedelta:
    return timedelta(days=int(os.environ.get("FORTKNOXX_TOKEN_OWNER_STALE_DAYS", "").strip() or 30))


def _refusal(owner: dict[str, Any] | None, principal: Principal) -> str | None:
    if not owner or owner.get("disabled_at") or not owner.get("role"):
        return "owner_inactive"
    if owner["tenant_id"] != principal.tenant_id:
        return "owner_moved"
    seen = owner.get("last_login_at")
    if seen is None or datetime.now(UTC) - aware(seen) > _stale_after():
        return "owner_stale"
    if not role_covers(UserRole(owner["role"]), principal.role):
        return "owner_role"
    return None


async def _note(db: Any, doc: dict[str, Any], reason: str) -> None:
    """Audited once per reason: a CI job retries for days."""
    from services.audit_writer import record_audit

    changed = await db.api_tokens.update_one(
        {"_id": doc["_id"], "owner_refusal": {"$ne": reason}}, {"$set": {"owner_refusal": reason}}
    )
    if changed.modified_count:
        await record_audit(
            action="token.refused_owner", target_type="api_token", target_id=doc["_id"],
            diff={"reason": reason}, actor_id=doc["user_id"], actor_kind="api_token",
            tenant_id=doc["tenant_id"],
        )  # fmt: skip


async def check(db: Any, principal: Principal, doc: dict[str, Any]) -> Principal | None:
    owner = await db.users.find_one({"_id": doc["user_id"]})
    if reason := _refusal(owner, principal):
        await _note(db, doc, reason)
        return None
    if UserRole(owner["role"]) in TENANT_WIDE_ROLES:
        return principal
    return replace(principal, repo_ids=principal.repo_ids & frozenset(owner.get("repo_ids") or ()))
