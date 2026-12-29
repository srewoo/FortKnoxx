"""Tenants, issued API tokens, and the idempotent migration to tenant data."""

from __future__ import annotations

import logging
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from auth.api_auth import hash_token
from auth.models import UserRole
from auth.principal import DEFAULT_TENANT, TENANT_WIDE_ROLES
from db_client.tenant_scope import REPO_FIELD, TENANT_COLLECTIONS

logger = logging.getLogger(__name__)

TOKEN_KINDS = ("api_token", "service", "mcp", "runner")
TENANT_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$")
PUBLIC_TOKEN_FIELDS = {"_id": 1, "name": 1, "role": 1, "kind": 1, "repo_ids": 1, "scopes": 1, "tenant_id": 1,
                       "user_id": 1, "created_at": 1, "created_by": 1, "expires_at": 1, "revoked_at": 1}  # fmt: skip


class TokenRequestError(ValueError):
    """The requested token breaks a separation-of-duties rule."""


def check_token_request(*, role: UserRole, kind: str, repo_ids: list[str]) -> None:
    if kind == "mcp" and role is UserRole.ADMIN:
        raise TokenRequestError("agent (mcp) tokens cannot be admin")
    if role not in TENANT_WIDE_ROLES and not repo_ids and kind != "runner":
        raise TokenRequestError(f"role {role.value} needs at least one repo_id")
    if role in TENANT_WIDE_ROLES and repo_ids:
        raise TokenRequestError(f"role {role.value} sees every repository; repo_ids must be empty")


def build_token(
    *, tenant_id: str, name: str, role: UserRole, kind: str, repo_ids: list[str], scopes: list[str],
    ttl_days: int, created_by: str, now: datetime | None = None, user_id: str | None = None,
) -> tuple[str, dict[str, Any]]:  # fmt: skip
    """Return ``(secret, document)``; only the hash is ever stored."""
    check_token_request(role=role, kind=kind, repo_ids=repo_ids)
    now = now or datetime.now(UTC)
    secret = f"fkx_{secrets.token_urlsafe(32)}"
    digest = hash_token(secret)
    return secret, {
        "_id": digest[:12],
        "token_hash": digest,
        "tenant_id": tenant_id,
        "name": name,
        "role": role.value,
        "kind": kind,
        "repo_ids": sorted(set(repo_ids)),
        "scopes": sorted(set(scopes)),
        "created_at": now.isoformat(),
        "created_by": created_by,
        "expires_at": (now + timedelta(days=ttl_days)).isoformat(),
        "revoked_at": None,
        "user_id": user_id,  # the owner; None: a service token
    }


async def ensure_indexes(db: Any) -> None:
    await db.tenants.create_index("slug", unique=True)
    await db.api_tokens.create_index("token_hash", unique=True)
    await db.api_tokens.create_index([("tenant_id", 1), ("revoked_at", 1)])
    for name, field in REPO_FIELD.items():
        await db[name].create_index([("tenant_id", 1), (field, 1)])
    for name in ("scans", "vulnerabilities"):
        await db[name].create_index([("tenant_id", 1), ("id", 1)])
    for name in ("vulnerabilities", "pull_request_findings"):  # requests waiting for review
        await db[name].create_index([("tenant_id", 1), ("dismissal.state", 1)])
    await db.settings.create_index([("tenant_id", 1), ("category", 1), ("key", 1)])
    await db.fix_proposals.create_index([("tenant_id", 1), ("finding_id", 1), ("patch_hash", 1)])
    await db.fix_pull_requests.create_index([("tenant_id", 1), ("record_id", 1)], unique=True)
    await db.hidden_findings.create_index([("tenant_id", 1), ("scan_id", 1), ("stage", 1), ("seq", 1)])


async def migrate(db: Any) -> dict[str, int]:
    """Stamp pre-tenancy documents with the default tenant. Safe to re-run.

    Runs at every startup: without it, an upgraded deployment would see an
    empty dashboard, because scoped queries only match stamped documents.
    """
    await db.tenants.update_one(
        {"_id": DEFAULT_TENANT},
        {"$setOnInsert": {"slug": DEFAULT_TENANT, "name": "Default", "active": True,
                          "created_at": datetime.now(UTC).isoformat()}},
        upsert=True,
    )  # fmt: skip
    stamped: dict[str, int] = {}
    for name in TENANT_COLLECTIONS:
        result = await db[name].update_many(
            {"tenant_id": {"$exists": False}}, {"$set": {"tenant_id": DEFAULT_TENANT}}
        )
        if result.modified_count:
            stamped[name] = result.modified_count
    # Audit rows written before tenancy carry the old placeholder id.
    placeholder = "00000000-0000-0000-0000-000000000001"
    result = await db.audit_log.update_many(
        {"tenant_id": placeholder}, {"$set": {"tenant_id": DEFAULT_TENANT}}
    )
    if result.modified_count:
        stamped["audit_log"] = stamped.get("audit_log", 0) + result.modified_count
    await ensure_indexes(db)
    if stamped:
        logger.info("tenancy migration stamped %s", stamped)
    return stamped
