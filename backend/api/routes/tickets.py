"""Jira issues linked to findings (ADR-031). A ticket never changes a finding or the gate."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from api import deps
from api.schemas.notifications import ScanTickets, TicketRequest
from auth.permissions import allowed
from engines.feature_tiers import require_experimental
from services.notify.jira import tickets
from services.notify.scan_facts import kind_of

router = APIRouter(tags=["tickets"], dependencies=[Depends(require_experimental("notifications"))])


async def _finding(db: Any, finding_id: str) -> dict[str, Any]:
    finding = await db.vulnerabilities.find_one({"id": finding_id}, {"_id": 0})
    if finding:
        return finding
    if await db.pull_request_findings.find_one({"id": finding_id}, {"_id": 0, "id": 1}):
        detail = {"message": "Findings of pull request scans get no ticket", "destinations": []}
        raise HTTPException(status.HTTP_409_CONFLICT, detail)
    raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")


@router.get("/scans/detail/{scan_id}/tickets", response_model=ScanTickets)
async def scan_tickets(scan_id: str, request: Request, db=Depends(deps.get_db)) -> dict[str, Any]:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    by_finding, queued = await tickets.tickets_for_scan(db, scan)
    pairs = []
    if allowed(request.state.principal, "ticket:write") and kind_of(scan) in ("repository", "live", "agent"):
        pairs = await tickets.covering(db, scan["repo_id"])
    meta = {"can_create": bool(pairs), "destinations": tickets.choices(pairs), "queued": queued}
    return {"data": by_finding, "meta": meta}


@router.post("/findings/{finding_id}/ticket", status_code=202)
async def create_ticket(finding_id: str, payload: TicketRequest, db=Depends(deps.get_db)) -> JSONResponse:
    finding = await _finding(db, finding_id)
    try:
        answer = await tickets.request_ticket(db, finding, payload.destination_id)
    except tickets.TicketRefused as exc:
        detail = {"message": str(exc), "destinations": exc.destinations}
        raise HTTPException(status.HTTP_409_CONFLICT, detail) from exc
    return JSONResponse(answer, status_code=200 if "link" in answer else 202)


@router.delete("/findings/{finding_id}/ticket/{link_id}", status_code=204)
async def unlink_ticket(finding_id: str, link_id: str, db=Depends(deps.get_db)) -> Response:
    finding = await _finding(db, finding_id)
    if not await tickets.unlink(db, finding, link_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Ticket link not found")
    return Response(status_code=204)
