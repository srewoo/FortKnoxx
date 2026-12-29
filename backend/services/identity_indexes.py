"""Indexes for accounts, sessions and the audit read API (ADR-030)."""

from __future__ import annotations

from typing import Any


async def ensure_identity_indexes(db: Any) -> None:
    # The only identity key: an e-mail address can be changed or reassigned.
    await db.users.create_index([("issuer", 1), ("subject", 1)], unique=True)
    await db.users.create_index([("tenant_id", 1), ("role", 1)])
    for name in ("sessions", "oidc_states"):
        await db[name].create_index("expires_at", expireAfterSeconds=0)
    await db.sessions.create_index("user_id")
    await db.api_tokens.create_index("user_id")
    await db.audit_log.create_index([("tenant_id", 1), ("action", 1), ("ts", -1)])
    await db.audit_log.create_index([("tenant_id", 1), ("actor_id", 1), ("ts", -1)])
