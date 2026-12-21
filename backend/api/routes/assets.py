"""Registered assets as a safe DTO (SIE spec §7.1 ``/assets``, §8.6 ``security://assets``).

WHY a separate view from ``/repositories``: these responses go to AI agents
over MCP. They carry only what an agent needs to choose a scan target —
never the stored git access token or credentials embedded in a URL.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit, urlunsplit

from fastapi import APIRouter, Depends, HTTPException, Query

from api import deps
from services.scan_state import normalize_status

router = APIRouter(tags=["assets"])

_FIELDS = (
    "id",
    "name",
    "branch",
    "provider",
    "target_url",
    "target_environment",
    "openapi_url",
    "risk_context",
    "last_scan",
    "scan_status",
)


def _strip_credentials(url: str | None) -> str | None:
    if not url:
        return url
    parts = urlsplit(url)
    host = parts.hostname or ""
    netloc = host + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def to_asset(repo: dict[str, Any]) -> dict[str, Any]:
    asset = {k: repo.get(k) for k in _FIELDS}
    asset["repository_url"] = _strip_credentials(repo.get("url"))
    asset["type"] = "application" if repo.get("target_url") else "repository"
    return asset


@router.get("/assets")
async def list_assets(limit: int = Query(default=200, ge=1, le=1000), db=Depends(deps.get_db)) -> dict[str, Any]:
    repos = await db.repositories.find({}, {"_id": 0, "access_token": 0}).limit(limit).to_list(limit)
    return {"data": [to_asset(r) for r in repos], "meta": {"returned": len(repos), "limit": limit}}


@router.get("/assets/{asset_id}")
async def get_asset(asset_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    repo = await db.repositories.find_one({"id": asset_id}, {"_id": 0, "access_token": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Asset not found")
    return to_asset(repo)


@router.get("/assets/{asset_id}/history")
async def get_asset_history(
    asset_id: str, limit: int = Query(default=20, ge=1, le=200), db=Depends(deps.get_db)
) -> dict[str, Any]:
    if not await db.repositories.find_one({"id": asset_id}, {"_id": 0, "id": 1}):
        raise HTTPException(status_code=404, detail="Asset not found")
    projection = {
        "_id": 0,
        "id": 1,
        "status": 1,
        "status_reasons": 1,
        "started_at": 1,
        "completed_at": 1,
        "profile": 1,
        "tier": 1,
        "critical_count": 1,
        "high_count": 1,
        "vulnerabilities_count": 1,
    }
    scans = await db.scans.find({"repo_id": asset_id}, projection).sort("started_at", -1).limit(limit).to_list(limit)
    for scan in scans:
        scan["status"] = normalize_status(scan.get("status")).value
    return {"asset_id": asset_id, "data": scans}
