"""Dismissals waiting for a second person, and their approval or rejection (ADR-020).

Like the triage PATCH, deciding is not part of the MCP tool surface, and agent
tokens never hold ``vuln:dismiss_blocking``.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from auth.api_auth import Principal, require_api_auth
from auth.identity import actor_id
from services.dismissal_apply import settle
from services.dismissal_review import AwaitingReview, check_decision, review_mode
from services.finding_shape import public_row
from services.finding_store import COLLECTIONS, locate
from services.finding_triage import TriageError
from services.review_events import dismissal_decided

router = APIRouter(tags=["triage"])

_MAX_PENDING = 5000


class DismissalReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # The request the reviewer saw: it may have been withdrawn and replaced since.
    request_id: str = Field(min_length=1, max_length=64)
    decision: Literal["approve", "reject"]
    reason: str | None = Field(default=None, max_length=2000)


@router.get("/findings/pending-dismissals")
async def list_pending_dismissals(
    repo_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100_000),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    """One finding per request, oldest first."""
    query: dict[str, Any] = {"dismissal.state": "pending"}
    if repo_id:
        query["repo_id"] = repo_id
    requests: dict[str, dict[str, Any]] = {}
    for name in COLLECTIONS:
        for finding in await db[name].find(query, {"_id": 0}).to_list(_MAX_PENDING):
            requests.setdefault(finding["dismissal"]["id"], finding)
    rows = sorted(requests.values(), key=lambda f: f["dismissal"]["requested_at"])
    page = rows[offset : offset + limit]
    meta = {
        "mode": review_mode(),
        "limit": limit,
        "offset": offset,
        "returned": len(page),
        "total": len(rows),
    }
    return {"data": [public_row(row) for row in page], "meta": meta}


@router.post("/findings/{finding_id}/dismissal-review")
async def review_dismissal(
    finding_id: str,
    payload: DismissalReviewRequest,
    background_tasks: BackgroundTasks,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
    git=Depends(deps.get_git_integration),
) -> dict[str, Any]:
    located = await locate(db, {"id": finding_id})
    if not located:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    collection, finding = located
    approve = payload.decision == "approve"
    try:
        record = check_decision(
            finding, payload.request_id, principal, approve=approve, reason=payload.reason
        )
    except AwaitingReview as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc
    except TriageError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    settled = await settle(
        db, git, background_tasks, record["id"],
        approve=approve, actor=actor_id(principal), reason=payload.reason,
    )  # fmt: skip
    if not settled:
        raise HTTPException(status.HTTP_409_CONFLICT, "This request is no longer waiting for review")
    decided = await db[collection].find_one({"id": finding_id}, {"_id": 0})
    await dismissal_decided(db, decided or finding, record["id"], approve=approve)
    return public_row(decided or finding)
