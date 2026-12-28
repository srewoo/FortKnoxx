"""Scans of container images (ADR-032): ask for one, list those of a repository."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from engines.feature_tiers import require_experimental
from services import image_ref, image_scan
from services.audit_writer import record_audit

router = APIRouter(tags=["images"], dependencies=[Depends(require_experimental(image_scan.FEATURE))])
BASE = "/repositories/{repo_id}/images/scans"


class ImageScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reference: str = Field(min_length=1, max_length=image_ref.MAX_LENGTH)


class ImageFacts(BaseModel):
    model_config = ConfigDict(extra="ignore")

    reference: str
    registry: str
    repository: str
    tag: str | None = None
    requested_digest: str | None = None
    digest: str | None = None  # None: not scanned yet, or the registry's digest was not reported
    image_id: str | None = None
    os: str | None = None
    os_end_of_life: bool | None = None
    size_bytes: int | None = None
    failure: str | None = None


class ImageScanRow(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    status: str
    started_at: str | None = None
    completed_at: str | None = None
    error_message: str | None = None
    image: ImageFacts
    # None: the scan did not end with a report, so nothing was counted.
    vulnerabilities_count: int | None = None
    critical_count: int | None = None
    high_count: int | None = None
    medium_count: int | None = None
    low_count: int | None = None


class ListMeta(BaseModel):
    total: int
    returned: int
    offset: int
    registries: list[str]


class ImageScanList(BaseModel):
    data: list[ImageScanRow]
    meta: ListMeta


class Queued(BaseModel):
    scan_id: str
    status: str
    reference: str


async def _repo(db: Any, repo_id: str) -> None:
    if not await db.repositories.find_one({"id": repo_id}, {"_id": 0, "id": 1}):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")


@router.post(BASE, status_code=202, response_model=Queued)
async def scan_image(
    repo_id: str, payload: ImageScanRequest, request: Request, background_tasks: BackgroundTasks,
    db=Depends(deps.get_db),
) -> dict[str, Any]:  # fmt: skip
    await _repo(db, repo_id)
    principal = getattr(request.state, "principal", None)
    try:
        doc = await image_scan.start(
            db, repo_id, payload.reference, actor=getattr(principal, "token_id", "") or ""
        )
    except image_ref.RefRefused as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except image_scan.Busy as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    reference = doc["image"]["reference"]
    await record_audit(action="image_scan.started", target_type="scan", target_id=doc["id"],
                       diff={"repo_id": repo_id, "reference": reference})  # fmt: skip
    background_tasks.add_task(image_scan.run, db, doc["id"], repo_id, reference)
    return {"scan_id": doc["id"], "status": doc["status"], "reference": reference}


@router.get(BASE, response_model=ImageScanList)
async def list_image_scans(
    repo_id: str, limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0, le=100_000),
    db=Depends(deps.get_db),
) -> dict[str, Any]:  # fmt: skip
    await _repo(db, repo_id)
    rows, total = await image_scan.listing(db, repo_id, limit=limit, offset=offset)
    meta = {"total": total, "returned": len(rows), "offset": offset,
            "registries": sorted(image_ref.allowed_registries())}  # fmt: skip
    return {"data": rows, "meta": meta}
