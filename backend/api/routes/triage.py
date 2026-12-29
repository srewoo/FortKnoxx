"""Finding search and human triage (SIE spec §7.1, §7.5, §9.2).

``PATCH /findings/{id}`` is deliberately absent from the MCP tool surface, and
a token that may not take a blocking finding out of the release gate alone only
asks for it (services/dismissal_review.py).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from auth.api_auth import Principal, require_api_auth
from auth.identity import actor_id
from auth.permissions import allowed
from services.approvals import ApprovalError, require_approval
from services.dismissal_review import AwaitingReview, guard_pending, plan_dismissal
from services.finding_shape import public_row
from services.finding_store import PULL_REQUEST_FINDINGS, locate
from services.finding_triage import TriageError, TriageStatus, effective_status, plan_transition
from services.review_events import dismissal_requested
from services.triage_effects import record_event, refresh_scan, tier_for
from services.triage_memory import load_decisions, rule_accuracy

router = APIRouter(tags=["triage"])
_MAX_PAGE = 500


class TriageUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: TriageStatus
    reason: str | None = Field(default=None, max_length=2000)
    owner: str | None = Field(default=None, min_length=1, max_length=256)
    due_date: datetime | None = None
    expires_at: datetime | None = None
    authorization_id: str | None = Field(default=None, max_length=128)
    # Environment named in the accept_risk approval's scope.
    environment: Literal["development", "staging", "production"] = "production"


def _csv(value: str | None) -> list[str]:
    return [v.strip().lower() for v in (value or "").split(",") if v.strip()]


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _with_effective_status(finding: dict[str, Any]) -> dict[str, Any]:
    return {**public_row(finding), "triage_status": effective_status(finding).value}


@router.get("/findings")
async def search_findings(
    repo_id: str | None = None,
    scan_id: str | None = None,
    severity: str | None = Query(default=None, description="csv, e.g. critical,high"),
    triage_status: str | None = Query(default=None, description="csv of triage statuses"),
    scanner: str | None = None,
    category: str | None = None,
    owner: str | None = None,
    first_seen_after: datetime | None = None,
    first_seen_before: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=_MAX_PAGE),
    offset: int = Query(default=0, ge=0, le=100_000),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    if not repo_id and not scan_id:
        # Unscoped searches would scan the whole collection.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "repo_id or scan_id is required")
    query: dict[str, Any] = {}
    if repo_id:
        query["repo_id"] = repo_id
    if scan_id:
        query["scan_id"] = scan_id
    if severity:
        query["severity"] = {"$in": _csv(severity)}
    if scanner:
        query["detected_by"] = scanner
    if category:
        query["category"] = category
    if owner:
        query["triage_owner"] = owner
    # created_at is stored as a BSON date by the scan aggregator.
    created: dict[str, datetime] = {}
    if first_seen_after:
        created["$gte"] = _aware(first_seen_after)
    if first_seen_before:
        created["$lte"] = _aware(first_seen_before)
    if created:
        query["created_at"] = created

    wanted = set(_csv(triage_status))
    rows = (
        await db.vulnerabilities.find(query, {"_id": 0}).sort("created_at", -1).skip(offset).limit(limit).to_list(limit)
    )
    findings = [_with_effective_status(f) for f in rows]
    if wanted:
        # Filtered after reading: "expiry_review" is partly derived from dates.
        findings = [f for f in findings if f["triage_status"] in wanted]
    return {"data": findings, "meta": {"limit": limit, "offset": offset, "returned": len(findings)}}


async def _plan(
    db: Any, finding: dict[str, Any], payload: TriageUpdateRequest, principal: Principal
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The validated change and its history event, including what waits for a reviewer."""
    guard_pending(finding, payload.status)
    update, event = plan_transition(
        finding,
        payload.status,
        actor=actor_id(principal),
        reason=payload.reason,
        owner=payload.owner,
        due_date=payload.due_date.isoformat() if payload.due_date else None,
        expires_at=payload.expires_at.isoformat() if payload.expires_at else None,
        approval_id=payload.authorization_id,
    )
    if payload.status == TriageStatus.ACCEPTED_RISK:
        await require_approval(
            db,
            payload.authorization_id,
            repo_id=finding.get("repo_id", ""),
            environment=payload.environment,
            action="accept_risk",
        )
    update.update(await plan_dismissal(db, finding, payload.status, principal, event["reason"]))
    record = update.get("dismissal")
    if record and record["state"] == "pending":
        event.update(dismissal="requested", dismissal_id=record["id"])
    update.update(tier_for({**finding, **update}, payload.status))
    return update, event


@router.patch("/findings/{finding_id}")
async def update_finding_triage(
    finding_id: str,
    payload: TriageUpdateRequest,
    background_tasks: BackgroundTasks,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
    git=Depends(deps.get_git_integration),
) -> dict[str, Any]:
    if payload.status == TriageStatus.ACCEPTED_RISK and not allowed(principal, "risk:accept"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission denied: risk:accept")
    located = await locate(db, {"id": finding_id})
    if not located:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    collection, finding = located
    try:
        update, event = await _plan(db, finding, payload, principal)
    except AwaitingReview as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except TriageError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc

    await db[collection].update_one({"id": finding_id}, {"$set": update})
    if collection == PULL_REQUEST_FINDINGS or "triage_tier" in update:
        await refresh_scan(db, git, collection, finding.get("scan_id"), background_tasks)
    action = "finding.dismissal_requested" if "dismissal" in event else "finding.triaged"
    diff = {k: event[k] for k in ("from", "to", "approval_id", "reason", "actor")}
    await record_event(db, event, action, diff)
    finding.update(update)
    await dismissal_requested(db, finding, update.get("dismissal"))
    return _with_effective_status(finding)


@router.get("/repositories/{repo_id}/scanner-accuracy")
async def get_scanner_accuracy(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    """How often each scanner rule was wrong, according to people's decisions in this repository."""
    if not await db.repositories.find_one({"id": repo_id}, {"_id": 0, "id": 1}):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    rows = rule_accuracy(await load_decisions(db, repo_id))
    decided = sum(r["false_positives"] + r["real"] for r in rows)
    return {"data": rows, "meta": {"decisions": decided}}


@router.get("/findings/{finding_id}/history")
async def get_finding_triage_history(finding_id: str, db=Depends(deps.get_db)) -> list[dict[str, Any]]:
    if not await locate(db, {"id": finding_id}, {"_id": 0, "id": 1}):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    events = await db.finding_triage_events.find({"finding_id": finding_id}, {"_id": 0}).sort("at", 1).to_list(1000)
    return [public_row(event) for event in events]
