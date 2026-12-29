"""Approval records for production actions and risk acceptance (SIE §7.6, §9.2).

Only principals in ``FORTKNOXX_APPROVER_TOKEN_IDS`` may create or revoke
approvals. Approvals are never deleted — revocation is a timestamp, so the
audit trail survives.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from auth.api_auth import Principal, require_api_auth
from auth.identity import actor_id
from auth.permissions import allowed
from services.approvals import Environment, build_approval, can_approve
from services.audit_writer import record_audit
from services.review_events import approval_changed

router = APIRouter(tags=["approvals"])
logger = logging.getLogger(__name__)


class ApprovalCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_id: str = Field(min_length=1, max_length=128)
    environment: Environment
    actions: list[str] = Field(min_length=1, max_length=6)
    reason: str = Field(min_length=10, max_length=1000)
    ttl_hours: int = Field(default=24, ge=1, le=168)


def _require_approver(principal: Principal, permission: str = "approval:create") -> None:
    # Issued tokens: the role decides. Environment tokens are all admins, so
    # they still have to be named explicitly before they can approve anything.
    if principal.kind in ("api_token", "user") and allowed(principal, permission):
        return
    if not can_approve(principal.token_id):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Caller is not an approver (configure FORTKNOXX_APPROVER_TOKEN_IDS)",
        )


@router.post("/approvals", status_code=status.HTTP_201_CREATED)
async def create_approval(
    payload: ApprovalCreateRequest,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    _require_approver(principal)
    if not await db.repositories.find_one({"id": payload.repo_id}, {"_id": 0, "id": 1}):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    try:
        approval = build_approval(
            repo_id=payload.repo_id,
            environment=payload.environment,
            actions=payload.actions,
            reason=payload.reason,
            ttl_hours=payload.ttl_hours,
            approver=actor_id(principal),
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    await db.approvals.insert_one(dict(approval))
    logger.info("approval created id=%s approver=%s scope=%s", approval["id"], principal.token_id, approval["scope"])
    await record_audit(
        action="approval.created", target_type="approval", target_id=approval["id"], diff=approval["scope"]
    )
    await approval_changed(db, approval)
    return approval


@router.get("/approvals")
async def list_approvals(
    repo_id: str | None = None,
    include_inactive: bool = False,
    db=Depends(deps.get_db),
) -> list[dict[str, Any]]:
    query: dict[str, Any] = {"scope.repo_id": repo_id} if repo_id else {}
    approvals = await db.approvals.find(query, {"_id": 0}).to_list(500)
    if include_inactive:
        return approvals
    now = datetime.now(UTC)
    return [a for a in approvals if a.get("revoked_at") is None and datetime.fromisoformat(a["expires_at"]) > now]


@router.post("/approvals/{approval_id}/revoke")
async def revoke_approval(
    approval_id: str,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    _require_approver(principal, "approval:revoke")
    approval = await db.approvals.find_one({"id": approval_id}, {"_id": 0})
    if not approval:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Approval not found")
    if approval.get("revoked_at"):
        return {"id": approval_id, "revoked_at": approval["revoked_at"], "changed": False}
    revoked_at = datetime.now(UTC).isoformat()
    await db.approvals.update_one(
        {"id": approval_id}, {"$set": {"revoked_at": revoked_at, "revoked_by": actor_id(principal)}}
    )
    await record_audit(action="approval.revoked", target_type="approval", target_id=approval_id)
    await approval_changed(db, approval, revoked=True)
    return {"id": approval_id, "revoked_at": revoked_at, "changed": True}
