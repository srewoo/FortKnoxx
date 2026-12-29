"""User accounts: disabling, erasing, and never leaving nobody to administer."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from auth import sessions
from auth.oidc import OidcSettings
from auth.principal import DEFAULT_TENANT
from auth.switches import env_tokens_enabled


async def other_active_admins(db: Any, tenant_id: str, user_id: str) -> int:
    return await db.users.count_documents(
        {"tenant_id": tenant_id, "role": "admin", "disabled_at": None, "_id": {"$ne": user_id}}
    )


async def would_lock_out(db: Any, user: dict[str, Any]) -> bool:
    """Taking admin from ``user`` leaves their tenant with no way to administer."""
    if env_tokens_enabled() or user.get("role") != "admin" or user.get("disabled_at"):
        return False
    return not await other_active_admins(db, user["tenant_id"], user["_id"])


async def end_access(db: Any, raw: Any, user_id: str, reason: str) -> None:
    """Sessions stop now; tokens are revoked for good, so older code refuses them too."""
    await sessions.revoke_user(raw, user_id, reason)
    await db.api_tokens.update_many(
        {"user_id": user_id, "revoked_at": None}, {"$set": {"revoked_at": datetime.now(UTC).isoformat()}}
    )


async def check_startup(db: Any, settings: OidcSettings | None) -> None:
    """Refuse to start an SSO install nobody could administer. ``db`` is the raw database."""
    if settings is None:
        return
    admin = await db.users.count_documents(
        {"tenant_id": DEFAULT_TENANT, "role": "admin", "disabled_at": None}
    )
    if settings.bootstrap or admin:
        return
    if not env_tokens_enabled():
        raise ValueError(
            "FORTKNOXX_ENV_TOKENS=disabled needs an active admin or FORTKNOXX_OIDC_BOOTSTRAP_ADMINS"
        )
    if not settings.role_map:
        raise ValueError(
            "SSO needs FORTKNOXX_OIDC_ROLE_MAP, FORTKNOXX_OIDC_BOOTSTRAP_ADMINS or an existing admin"
        )
