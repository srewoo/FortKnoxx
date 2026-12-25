"""Results in the formats other tools read: SARIF, CycloneDX, OpenVEX, and DefectDojo."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from exporters import openvex, sarif
from integrations.defectdojo import DefectDojoClient
from services import sbom_store
from services.audit_writer import record_audit
from services.scan_state import is_terminal
from services.scan_verdict import findings_of
from services.target_guard import TargetGuardError, validate_target_url
from settings import defectdojo

router = APIRouter(tags=["exports"])
logger = logging.getLogger(__name__)


async def _finished_scan(db: Any, scan_id: str) -> dict[str, Any]:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    if not is_terminal(scan.get("status")):
        raise HTTPException(status.HTTP_409_CONFLICT, "The scan is still running")
    return scan


@router.get("/scans/detail/{scan_id}/sarif")
async def get_sarif(scan_id: str, include_review: bool = False, db=Depends(deps.get_db)) -> dict[str, Any]:
    """SARIF 2.1.0, for GitHub code scanning and IDEs."""
    scan = await _finished_scan(db, scan_id)
    return sarif.export(await findings_of(db, scan, {} if include_review else None), scan=scan)


@router.get("/sbom/{repo_id}/cyclonedx")
async def get_cyclonedx(repo_id: str, db=Depends(deps.get_db)) -> Response:
    """Every package of the last scan, as Syft wrote it."""
    document = await sbom_store.load(db, repo_id)
    if document is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "No package list yet. Scan the repository with Syft on"
        )
    return Response(document, media_type="application/vnd.cyclonedx+json")


@router.get("/scans/detail/{scan_id}/vex")
async def get_vex(scan_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    """OpenVEX statements for the vulnerable dependencies, with your team's decisions."""
    scan = await _finished_scan(db, scan_id)
    return openvex.export(await findings_of(db, scan, {}), document_id=f"urn:uuid:{scan_id}")


class DefectDojoRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    base_url: str = Field(min_length=8, max_length=2048)
    api_token: str = Field(min_length=8, max_length=512, pattern=r"^[\x21-\x7e]+$")
    engagement_id: int = Field(ge=1)


@router.get("/settings/defectdojo")
async def get_defectdojo(manager=Depends(deps.get_settings_manager)) -> dict[str, Any]:
    saved = await defectdojo.load(manager)
    if saved is None:
        return {"configured": False}
    return {"configured": True, "base_url": saved.base_url, "engagement_id": saved.engagement_id}


@router.put("/settings/defectdojo")
async def save_defectdojo(
    payload: DefectDojoRequest, manager=Depends(deps.get_settings_manager)
) -> dict[str, Any]:
    try:
        # DefectDojo usually runs inside the company network.
        url = validate_target_url(payload.base_url, allow_private=True, allow_userinfo=True)
    except TargetGuardError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    await defectdojo.save(
        manager, defectdojo.DefectDojoSettings(url.rstrip("/"), payload.api_token, payload.engagement_id)
    )
    return await get_defectdojo(manager)


@router.delete("/settings/defectdojo", status_code=status.HTTP_204_NO_CONTENT)
async def delete_defectdojo(manager=Depends(deps.get_settings_manager)) -> Response:
    await defectdojo.delete(manager)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/scans/{scan_id}/exports/defectdojo")
async def send_to_defectdojo(
    scan_id: str, db=Depends(deps.get_db), manager=Depends(deps.get_settings_manager)
) -> dict[str, Any]:
    """Import the scan's findings into the saved DefectDojo engagement."""
    scan = await _finished_scan(db, scan_id)
    saved = await defectdojo.load(manager)
    if saved is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Set up DefectDojo in Settings first")
    findings = await findings_of(db, scan)
    try:  # the name may point elsewhere than when it was saved
        await asyncio.to_thread(validate_target_url, saved.base_url, allow_private=True, allow_userinfo=True)
    except TargetGuardError as exc:
        raise HTTPException(502, str(exc)) from exc
    client = DefectDojoClient(saved.base_url, saved.api_token)
    try:
        await client.import_scan(
            engagement_id=saved.engagement_id,
            scan_type="SARIF",
            report_payload=sarif.export(findings, scan=scan),
        )
    except httpx.HTTPStatusError as exc:
        logger.warning("DefectDojo refused scan %s: %s", scan_id, exc.response.status_code)
        raise HTTPException(502, f"DefectDojo answered with an error ({exc.response.status_code})") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(502, "DefectDojo could not be reached") from exc
    await record_audit(
        action="scan.exported", target_type="scan", target_id=scan_id, diff={"to": "defectdojo"}
    )
    return {"sent": len(findings)}
