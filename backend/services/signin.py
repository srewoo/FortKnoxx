"""What a verified sign-in does to the user's row.

Uses the raw database with an explicit tenant: nobody is authenticated yet.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from pymongo.errors import DuplicateKeyError

from auth import sessions
from auth.oidc import OidcSettings
from auth.oidc.claims import Decision, Refused, decide
from auth.principal import DEFAULT_TENANT
from services.audit_writer import record_audit


async def _audit(action: str, user: dict[str, Any], **diff: Any) -> None:
    await record_audit(
        action=action, target_type="user", target_id=user["_id"], diff=diff,
        actor_id=user["_id"], actor_kind="user", tenant_id=user["tenant_id"],
    )  # fmt: skip


async def _tenant_exists(db: Any, tenant_id: str) -> bool:
    if tenant_id == DEFAULT_TENANT:
        return True
    tenant = await db.tenants.find_one({"_id": tenant_id}, {"active": 1})
    return bool(tenant and tenant.get("active"))


def _profile(claims: Mapping[str, Any]) -> dict[str, Any]:
    def text(name: str) -> str | None:
        value = claims.get(name)
        return value[:320] if isinstance(value, str) else None

    return {
        "email": text("email"), "email_verified": claims.get("email_verified") is True,
        "display_name": text("name") or text("preferred_username"),
    }  # fmt: skip


async def _create(db: Any, settings: OidcSettings, subject: str, values: dict[str, Any]) -> dict[str, Any]:
    user = {
        "_id": f"usr_{uuid.uuid4().hex}", "issuer": settings.issuer, "subject": subject, "repo_ids": [],
        "disabled_at": None, "disabled_by": None, "created_at": datetime.now(UTC), **values,
    }  # fmt: skip
    await db.users.insert_one(user)
    await _audit("user.created", user, role=user["role"], sub=subject)
    return user


async def _update(db: Any, user: dict[str, Any], values: dict[str, Any]) -> dict[str, Any]:
    moved = values["tenant_id"] != user["tenant_id"]
    if moved:
        values["repo_ids"] = []  # the old tenant's repositories mean nothing in the new one
    await db.users.update_one({"_id": user["_id"]}, {"$set": values})
    changed = {**user, **values}
    if moved or values["role"] != user["role"]:
        await sessions.revoke_user(db, user["_id"], "role_changed")
        await _audit("user.role_changed", changed, before=user["role"], after=values["role"])
    return changed


async def _store(
    db: Any,
    settings: OidcSettings,
    claims: Mapping[str, Any],
    user: dict[str, Any] | None,
    decision: Decision,
) -> dict[str, Any]:
    values = {
        **_profile(claims), "tenant_id": decision.tenant_id, "role_source": decision.role_source,
        "role": decision.role.value if decision.role else None,
    }  # fmt: skip
    if decision.role:
        values["last_login_at"] = datetime.now(UTC)  # their own tokens depend on it
    if user is None:
        try:
            return await _create(db, settings, claims["sub"], values)
        except DuplicateKeyError:  # the same person in two tabs
            user = await db.users.find_one({"issuer": settings.issuer, "subject": claims["sub"]})
    return await _update(db, user, values)


async def sign_in(
    db: Any, settings: OidcSettings, claims: Mapping[str, Any]
) -> tuple[dict[str, Any], Decision]:
    """The user and what they may have, or ``Refused``. ``claims`` are already verified."""
    subject = claims["sub"]
    user = await db.users.find_one({"issuer": settings.issuer, "subject": subject})
    tenant = user["tenant_id"] if user else None
    if user and user.get("disabled_at"):
        raise Refused("disabled", subject=subject, tenant_id=tenant)
    try:
        decision = decide(claims, settings, user)
    except Refused as exc:
        exc.tenant_id = tenant
        raise
    if decision.role and not await _tenant_exists(db, decision.tenant_id):
        raise Refused("no_role", subject=subject, tenant_id=tenant)
    stored = await _store(db, settings, claims, user, decision)
    if not decision.role:
        raise Refused("no_role", subject=subject, tenant_id=stored["tenant_id"])
    if decision.role_source == "bootstrap":
        await _audit("user.bootstrap_admin", stored, sub=subject)
    return stored, decision
