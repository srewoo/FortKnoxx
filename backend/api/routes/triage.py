"""Finding search and human triage (SIE spec §7.1, §7.5, §9.2).

``PATCH /findings/{id}`` is deliberately absent from the MCP tool surface:
an AI agent can explain and prioritise findings but never dismiss them.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from auth.api_auth import Principal, require_api_auth
from auth.permissions import allowed
from services.approvals import ApprovalError, require_approval
from services.audit_writer import record_audit
from services.finding_store import PULL_REQUEST_FINDINGS, locate
from services.finding_triage import TriageError, TriageStatus, effective_status, plan_transition
from services.pull_requests.decision import after_decision
from services.triage_effects import recount_scan, tier_for
from services.triage_memory import load_decisions, rule_accuracy

router = APIRouter(tags=["triage"])
logger = logging.getLogger(__name__)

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
    finding["triage_status"] = effective_status(finding).value
    return finding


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
        update, event = plan_transition(
            finding,
            payload.status,
            actor=principal.token_id,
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
    except TriageError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    except ApprovalError as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc

    tier = tier_for({**finding, **update}, payload.status)
    update.update(tier)
    await db[collection].update_one({"id": finding_id}, {"$set": update})
    if collection == PULL_REQUEST_FINDINGS:
        background_tasks.add_task(after_decision, db, git, finding["scan_id"])
    elif tier:
        await recount_scan(db, finding.get("scan_id"))
    event["id"] = f"tev_{uuid.uuid4().hex}"
    await db.finding_triage_events.insert_one(dict(event))
    logger.info("triage %s %s->%s by %s", finding_id, event["from"], event["to"], principal.token_id)
    await record_audit(
        action="finding.triaged",
        target_type="finding",
        target_id=finding_id,
        diff={"from": event["from"], "to": event["to"], "approval_id": event["approval_id"]},
    )
    finding.update(update)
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
    return await db.finding_triage_events.find({"finding_id": finding_id}, {"_id": 0}).sort("at", 1).to_list(1000)
