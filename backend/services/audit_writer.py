"""Append-only audit-log writer (Phase 2).

WHY this is the first real Postgres write path: ADR-008 makes audit_log
Postgres-native (RLS + ACID + per-tenant time-range queries). Routes
should call ``record_audit(...)`` after any state-changing action.

Every event goes to the Mongo ``audit_log`` collection (ADR-015), which is
what ``GET /api/audit`` reads; with POSTGRES_DSN set it is written to
Postgres as well (ADR-030). Both writes are best effort: an audit write must
never fail a user-visible request, so the trail can have gaps while a
database is failing. It is not proof that nothing happened.

The function never raises; it returns ``True`` if a row was written,
``False`` otherwise. Tests assert on the row contents via the session
factory override.
"""

from __future__ import annotations

import logging
import os
import uuid
from collections.abc import Mapping
from datetime import UTC
from typing import Any

logger = logging.getLogger(__name__)

# The Postgres table keys tenants and actors by UUID, which API tokens don't
# have; that optional path keeps these placeholders. Mongo, the default,
# records the real tenant and token handle (see _record_mongo).
_SYSTEM_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-000000000001")
_SYSTEM_ACTOR_ID = uuid.UUID("00000000-0000-0000-0000-000000000002")


def _postgres_enabled() -> bool:
    return bool(os.environ.get("POSTGRES_DSN"))


def _uuid_or(value: uuid.UUID | str | None, fallback: uuid.UUID) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else fallback


async def record_audit(
    *,
    action: str,
    target_type: str,
    target_id: str,
    diff: Mapping[str, Any] | None = None,
    actor_id: uuid.UUID | str | None = None,
    tenant_id: uuid.UUID | str | None = None,
    trace_id: str | None = None,
    session_factory: Any | None = None,
    actor_kind: str | None = None,
    ip: str | None = None,
) -> bool:
    """Best-effort audit-log write; True if at least one store took it.

    ``session_factory`` replaces the Postgres session, and then only Postgres is
    written: tests use it to inject an in-memory session.
    """
    event: dict[str, Any] = {
        "action": action, "target_type": target_type, "target_id": str(target_id),
        "diff": dict(diff or {}), "trace_id": trace_id,
    }  # fmt: skip
    stored = False
    if session_factory is None:
        stored = await _record_mongo(
            actor_id=actor_id, tenant_id=tenant_id, actor_kind=actor_kind, ip=ip, **event
        )
    if session_factory is not None or _postgres_enabled():
        event.update(
            actor_id=_uuid_or(actor_id, _SYSTEM_ACTOR_ID), tenant_id=_uuid_or(tenant_id, _SYSTEM_TENANT_ID)
        )
        stored = await _record_postgres(event, session_factory) or stored
    return stored


async def _record_postgres(event: dict[str, Any], session_factory: Any | None) -> bool:
    try:
        from db_client.models import AuditLog
    except Exception as exc:  # noqa: BLE001
        logger.warning("audit skipped (db_client import failed): %s", exc)
        return False

    if session_factory is None:
        from db_client import get_session as session_factory

    try:
        async with session_factory() as session:
            session.add(AuditLog(**event))
        return True
    except Exception as exc:  # noqa: BLE001 — must not fail the request.
        logger.error(
            "audit write failed: action=%s target=%s/%s err=%s",
            event["action"],
            event["target_type"],
            event["target_id"],
            exc,
        )
        return False


async def _record_mongo(
    *,
    actor_id: uuid.UUID | str | None,
    tenant_id: uuid.UUID | str | None,
    actor_kind: str | None,
    ip: str | None,
    target_id: str,
    **fields: Any,
) -> bool:
    """Append one event to Mongo ``audit_log``. Nothing updates or deletes these documents."""
    from datetime import datetime

    from api import deps
    from auth import identity
    from auth.principal import current_principal, current_tenant

    principal = current_principal()
    actor = str(actor_id) if actor_id else identity.actor_id(principal) if principal else "system"
    if deps.state.db is None:
        logger.warning("audit skipped (no database bound): action=%s", fields.get("action"))
        return False
    doc = {
        "_id": str(uuid.uuid4()),
        "ts": datetime.now(UTC),
        "tenant_id": str(tenant_id) if tenant_id else current_tenant(),
        "actor_id": actor,
        "actor_kind": actor_kind or (principal.kind if principal else "system"),
        "ip": ip,
        "target_id": target_id,
        **fields,
    }
    try:
        await deps.state.db.audit_log.insert_one(doc)
    except Exception as exc:  # noqa: BLE001 - must not fail the request
        logger.error("audit write failed: action=%s target=%s err=%s", fields.get("action"), target_id, exc)
        return False
    return True
