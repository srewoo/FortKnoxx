"""Access matrix of a repository's API, and approval of its baseline (task 3.4)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from auth.api_auth import Principal, require_api_auth
from auth.identity import actor_id
from services import access_matrix as mx
from services.audit_writer import record_audit

router = APIRouter(tags=["access-matrix"])


class BaselineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=10, max_length=1000)


@router.get("/repositories/{repo_id}/access-matrix")
async def get_access_matrix(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    return {"latest": await mx.latest_matrix(db, repo_id), "baseline": await mx.baseline(db, repo_id)}


@router.get("/repositories/{repo_id}/access-matrix/diff")
async def get_access_matrix_diff(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    latest, approved = await mx.latest_matrix(db, repo_id), await mx.baseline(db, repo_id)
    if latest is None or approved is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Needs an access scan and an approved baseline")
    diff = mx.diff_cells(mx.cells_of(approved), mx.cells_of(latest))
    return {**diff, "widening": mx.is_widening(diff), "scan_id": latest["scan_id"],
            "commit_sha": latest.get("commit_sha")}  # fmt: skip


@router.post("/repositories/{repo_id}/access-matrix/baseline", status_code=status.HTTP_201_CREATED)
async def approve_access_baseline(
    repo_id: str,
    payload: BaselineRequest,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    """Accept a scan's matrix as what access *should* be. Needs the approver permission."""
    try:
        doc = await mx.approve_baseline(
            db, repo_id=repo_id, scan_id=payload.scan_id, approver=actor_id(principal), reason=payload.reason
        )
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    await record_audit(
        action="access_baseline.approved",
        target_type="repository",
        target_id=repo_id,
        diff={"baseline_id": doc["id"], "scan_id": payload.scan_id, "reason": payload.reason},
    )
    return doc
