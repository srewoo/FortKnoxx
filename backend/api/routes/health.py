"""Health check routes.

Extracted from server.py during Phase 1.5 of the F500 migration. The
behaviour is preserved verbatim — these handlers must remain fast,
side-effect-free, and dependency-tolerant (they are the first thing
load balancers and on-call engineers hit when something looks wrong).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse

from api import deps
from auth.api_auth import require_api_auth
from utils.scanner_health import check_all_scanners

router = APIRouter(tags=["health"])
logger = logging.getLogger(__name__)

_READY_TIMEOUT_S = 2.0


@router.get("/")
async def root() -> dict[str, str]:
    return {"message": "Security Intelligence Platform API", "version": "1.0.0"}


@router.get("/health")
async def health_check(
    client=Depends(deps.get_client),
) -> dict[str, Any]:
    health: dict[str, Any] = {
        "status": "healthy",
        "database": "unknown",
        "scanners": None,
    }

    try:
        await client.admin.command("ping")
        health["database"] = "connected"
    except Exception:  # noqa: BLE001 — logged; the public body must not leak internals.
        logger.exception("Health check: database ping failed")
        health["status"] = "unhealthy"
        health["database"] = "disconnected"

    report = deps.get_scanner_health_report()
    if report is not None:
        health["scanners"] = {
            "total": report.total_scanners,
            "available": report.available_count,
            "unavailable": report.unavailable_count,
            "is_healthy": report.is_healthy(),
        }
        if not report.is_healthy():
            health["status"] = "degraded"

    return health


@router.get("/live")
async def liveness() -> dict[str, str]:
    """Liveness: the process is serving requests. No dependency checks."""
    return {"status": "alive"}


@router.get("/ready")
async def readiness() -> JSONResponse:
    """Readiness: dependencies the API needs are reachable (503 otherwise).

    Separate from /health so an orchestrator stops routing traffic during a
    database outage without restarting a process that is otherwise fine.
    """
    try:
        # Not via Depends(get_client): an unbound client (startup not finished)
        # must read as "not ready", not as a 500.
        client = deps.get_client()
        await asyncio.wait_for(client.admin.command("ping"), timeout=_READY_TIMEOUT_S)
    except Exception:  # noqa: BLE001 — logged; body stays generic.
        logger.warning("Readiness check failed: database unreachable", exc_info=True)
        return JSONResponse(status_code=503, content={"status": "not_ready", "checks": {"database": "unreachable"}})
    return JSONResponse(status_code=200, content={"status": "ready", "checks": {"database": "ok"}})


# Reveals installed tool versions -> authenticated, unlike /health.
@router.get("/scanners/health", dependencies=[Depends(require_api_auth)])
async def get_scanner_health(
    settings_manager=Depends(deps.get_settings_manager),
) -> dict[str, Any]:
    report = deps.get_scanner_health_report()
    if report is not None:
        return report.to_dict()

    # Fallback: no cached report at startup — compute one on demand.
    try:
        scanner_settings = await settings_manager.get_scanner_settings()
        fresh = await check_all_scanners(scanner_settings)
        return fresh.to_dict()
    except Exception as exc:  # noqa: BLE001
        logger.exception("Scanner health check failed during request")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to check scanner health: {exc}",
        ) from exc
