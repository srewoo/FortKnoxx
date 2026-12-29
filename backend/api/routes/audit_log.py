"""Read the audit trail of the caller's tenant (ADR-030). There is no write or delete route."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from api import deps
from services import audit_query

router = APIRouter(tags=["audit"])


@router.get("/audit")
async def read_audit(
    action: str | None = Query(default=None, max_length=100),
    actor_id: str | None = Query(default=None, max_length=100),
    target_id: str | None = Query(default=None, max_length=200),
    since: datetime | None = None,
    until: datetime | None = None,
    cursor: str | None = Query(default=None, max_length=300),
    limit: int = Query(default=50, ge=1, le=200),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    wanted = audit_query.AuditFilter(
        action=action, actor_id=actor_id, target_id=target_id, since=since, until=until,
        cursor=cursor, limit=limit,
    )  # fmt: skip
    try:
        return await audit_query.page(db, wanted)
    except audit_query.BadCursor as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
