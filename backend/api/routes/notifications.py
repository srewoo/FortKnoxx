"""Notification destinations, the delivery log and the line on a scan (ADR-031)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from api import deps
from api.no_echo import NoEchoRoute
from api.schemas.notifications import (
    DeliveryList,
    DestinationList,
    DestinationOut,
    ProbeOut,
    ScanNotifications,
)
from engines.feature_tiers import require_experimental
from services.notify import config, lease, probe
from services.notify import status as delivery_status
from services.notify.models import EventName
from services.notify.outbound import Outbound
from services.pull_requests.report import scan_url
from services.stored_secrets import CredentialStoreUnavailable

router = APIRouter(
    tags=["notifications"],
    dependencies=[Depends(require_experimental("notifications"))],
    route_class=NoEchoRoute,
)

# Only events something emits; ``approval.requested`` has no producer.
AVAILABLE_EVENTS = [
    EventName.GATE_FAILED,
    EventName.FINDING_NEW_HIGH,
    EventName.SCAN_INCOMPLETE,
    EventName.RISK_EXPIRING,
    EventName.DISMISSAL_REVIEW,
    EventName.DISMISSAL_DECIDED,
    EventName.APPROVAL_GRANTED,
    EventName.APPROVAL_REVOKED,
]
_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Destination not found")


def get_outbound() -> Outbound:
    return Outbound()


def _refusal(exc: Exception) -> HTTPException:
    if isinstance(exc, config.DestinationNotFound):
        return _NOT_FOUND
    if isinstance(exc, CredentialStoreUnavailable):
        detail = "A secret can't be stored safely: set ENCRYPTION_MASTER_KEY and restart"
        return HTTPException(status.HTTP_409_CONFLICT, detail)
    return HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))


@router.get("/notifications/destinations", response_model=DestinationList)
async def list_destinations(db=Depends(deps.get_db), raw=Depends(deps.get_system_db)) -> dict[str, Any]:
    rows = []
    for destination in await config.list_destinations(db):
        dead = {"destination_id": destination.id, "state": "dead"}
        rows.append(
            {**destination.model_dump(), "dead_count": await db.notify_deliveries.count_documents(dead)}
        )
    meta = {
        "worker_running": await lease.worker_running(raw),
        "public_url_set": scan_url({"id": "x"}) is not None,
        "events_available": [event.value for event in AVAILABLE_EVENTS],
    }
    return {"data": rows, "meta": meta}


@router.post("/notifications/destinations", status_code=201, response_model=DestinationOut)
async def create_destination(
    payload: config.DestinationInput, request: Request, db=Depends(deps.get_db),
    outbound: Outbound = Depends(get_outbound),
) -> Any:  # fmt: skip
    actor = request.state.principal.token_id
    try:
        made = await config.create(db, payload, outbound=outbound, actor=actor)
    except (config.ConfigError, CredentialStoreUnavailable) as exc:
        raise _refusal(exc) from exc
    return made.model_dump()


@router.put("/notifications/destinations/{destination_id}", response_model=DestinationOut)
async def update_destination(
    destination_id: str, payload: config.DestinationInput, db=Depends(deps.get_db),
    outbound: Outbound = Depends(get_outbound),
) -> Any:  # fmt: skip
    try:
        changed = await config.update(db, destination_id, payload, outbound=outbound)
    except (config.ConfigError, config.DestinationNotFound, CredentialStoreUnavailable) as exc:
        raise _refusal(exc) from exc
    return changed.model_dump()


@router.delete("/notifications/destinations/{destination_id}", status_code=204)
async def delete_destination(destination_id: str, db=Depends(deps.get_db)) -> Response:
    if not await config.delete(db, destination_id):
        raise _NOT_FOUND
    return Response(status_code=204)


@router.post("/notifications/destinations/{destination_id}/test", response_model=ProbeOut)
async def test_destination(
    destination_id: str, db=Depends(deps.get_db), outbound: Outbound = Depends(get_outbound)
) -> dict[str, Any]:
    doc = await db.notify_destinations.find_one({"id": destination_id}, {"_id": 0})
    if not doc:
        raise _NOT_FOUND
    try:
        return await probe.probe(db, doc, outbound=outbound)
    except probe.TooMany as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, str(exc)) from exc


@router.get("/notifications/deliveries", response_model=DeliveryList)
async def list_deliveries(
    state: str | None = None,
    destination_id: str | None = None,
    cursor: str | None = Query(default=None, max_length=500),
    limit: int = Query(default=50, ge=1, le=100),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    try:
        rows, following = await delivery_status.deliveries(
            db, state=state, destination_id=destination_id, cursor=cursor, limit=limit
        )
    except delivery_status.BadCursor as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    return {"data": rows, "meta": {"next_cursor": following}}


@router.post("/notifications/deliveries/{delivery_id}/retry", status_code=202)
async def retry_delivery(delivery_id: str, db=Depends(deps.get_db)) -> dict[str, str]:
    try:
        found = await delivery_status.retry(db, delivery_id)
    except delivery_status.NotRetryable as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    if not found:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Delivery not found")
    return {"delivery_id": delivery_id}


@router.get("/scans/detail/{scan_id}/notifications", response_model=ScanNotifications)
async def scan_notifications(scan_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0, "id": 1, "notified_at": 1, "notify_error": 1})
    if not scan:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    return await delivery_status.scan_summary(db, scan)
