"""API catalogue with gap classes (task 2.5)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from api import deps
from engines.api_testing.ledger import ATTACK_CLASSES
from services.api_catalog import build_catalog, known_routes
from services.coverage_ledger import route_coverage_report

router = APIRouter(tags=["catalog"])


async def _require_repo(db: Any, repo_id: str) -> None:
    if not await db.repositories.find_one({"id": repo_id}, {"_id": 0, "id": 1}):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")


@router.get("/repositories/{repo_id}/catalog")
async def get_catalog(repo_id: str, untested_days: int = Query(30, ge=1, le=365),
                      db=Depends(deps.get_db)) -> dict[str, Any]:
    await _require_repo(db, repo_id)
    return await build_catalog(db, repo_id, untested_days=untested_days)


@router.get("/repositories/{repo_id}/coverage")
async def get_route_coverage(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    """What scans have actually sent, what was never tested, and attack classes never tried."""
    await _require_repo(db, repo_id)
    return await route_coverage_report(db, repo_id, await known_routes(db, repo_id), attack_classes=ATTACK_CLASSES)
