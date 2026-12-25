"""Read-side scan routes (list, get, delete).

Cancel and verification are also here; repository scans start in
``scan_start.py``, live scans in ``live_scans.py``.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from api import deps
from api.routes.live_scans import enforce_production_approval as _enforce_production_approval
from api.schemas import Scan
from api.schemas.live_scans import VerifyFindingRequest
from engines.triage.evidence_gate import CONFIRMED_QUERY
from services.attack_chain import correlate_attack_chains, correlate_repo_attack_graph
from services.coverage_ledger import build_coverage_ledger
from services.finding_store import delete_scan_findings
from services.live_result import run_fields
from services.pull_requests.publish import publish_ended
from services.release_gate import DEFAULT_POLICY
from services.scan_control import request_cancel
from services.scan_state import ScanState, is_terminal, normalize_status, scanner_runs_from_details
from services.verify_sandbox import execute_non_destructive_verification, pending_recheck

router = APIRouter(tags=["scans"])
logger = logging.getLogger(__name__)


def _hydrate_dates(scan: dict) -> dict:
    """Coerce ISO-8601 strings on date columns back to datetime.

    Mongo stores them as strings (we serialise via `.isoformat()` on
    write) but Pydantic's `Scan` model expects datetimes.
    """
    if isinstance(scan.get("started_at"), str):
        scan["started_at"] = datetime.fromisoformat(scan["started_at"])
    if scan.get("completed_at") and isinstance(scan["completed_at"], str):
        scan["completed_at"] = datetime.fromisoformat(scan["completed_at"])
    return scan


@router.get("/scans/{repo_id}", response_model=list[Scan])
async def list_scans_for_repo(
    repo_id: str,
    scan_type: Literal["pull_request"] | None = None,
    db=Depends(deps.get_db),
) -> list[dict]:
    """The repository's scans, or with ``scan_type=pull_request`` those of its pull requests."""
    kind = scan_type or {"$ne": "pull_request"}
    scans = await db.scans.find({"repo_id": repo_id, "scan_type": kind}, {"_id": 0}).sort("started_at", -1).to_list(1000)
    return [_hydrate_dates(s) for s in scans]


@router.get("/scans/detail/{scan_id}", response_model=Scan)
async def get_scan(
    scan_id: str,
    db=Depends(deps.get_db),
) -> dict:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return _hydrate_dates(scan)


@router.delete("/scans/{scan_id}")
async def delete_scan(
    scan_id: str,
    db=Depends(deps.get_db),
) -> dict:
    result = await db.scans.delete_one({"id": scan_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Scan not found")
    await delete_scan_findings(db, scan_id)
    return {"message": "Scan deleted successfully"}


@router.get("/scans/detail/{scan_id}/coverage")
async def get_scan_coverage(
    scan_id: str,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.get("coverage_ledger"):
        return _as_of_now(scan["coverage_ledger"], scan)

    vulns = await db.vulnerabilities.find({**{"scan_id": scan_id}, **CONFIRMED_QUERY}, {"_id": 0}).to_list(10000)
    exec_details = (scan.get("execution_report") or {}).get("scanner_details") or {}
    scanner_runs = scan.get("scanner_runs") or scanner_runs_from_details(exec_details) or [
        {
            "name": name,
            "status": "completed",
            "duration_ms": 0,
            "findings_count": len(items) if isinstance(items, list) else 0,
        }
        for name, items in (scan.get("scan_results") or {}).items()
    ]
    ledger = build_coverage_ledger(
        scan_id=scan_id,
        repo_id=scan.get("repo_id", "unknown"),
        tier=scan.get("tier", "auto"),
        scanner_runs=scanner_runs,
        findings=vulns,
        completeness=_completeness_from_status(scan.get("status")),
    )
    return _as_of_now(ledger, scan)


def _as_of_now(ledger: dict[str, Any], scan: dict[str, Any]) -> dict[str, Any]:
    """``final`` says whether the scan has ended; until then nothing in the ledger is a verdict."""
    shown = {**ledger, **run_fields(scan)}
    if is_terminal(scan.get("status")):
        return {**shown, "final": True}
    return {**shown, "scan_completeness": "IN_PROGRESS", "final": False}


def _completeness_from_status(status: str | None) -> str | None:
    """A terminal scan's own verdict outranks re-deriving it from scanner runs."""
    state = normalize_status(status)
    if state == ScanState.COMPLETED:
        # Optional scanners that were not installed are listed in the ledger
        # but did not stop the scan from being complete for its profile.
        return "COMPLETE"
    if is_terminal(status):
        return "PARTIAL"
    return None


@router.get("/policies/active")
async def get_active_policies() -> dict[str, Any]:
    return {
        **DEFAULT_POLICY,
        "require_all_scanners": True,
        "dast_require_registered_target": True,
        "dast_block_ssrf": True,
        "production_requires_approval": True,
        "gate_endpoint": "/api/scans/detail/{scan_id}/gate",
    }


@router.post("/scans/{scan_id}/cancel")
async def cancel_scan(
    scan_id: str,
    background_tasks: BackgroundTasks,
    db=Depends(deps.get_db),
    git=Depends(deps.get_git_integration),
) -> dict[str, Any]:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if is_terminal(scan.get("status")):
        return {"scan_id": scan_id, "status": normalize_status(scan.get("status")).value, "changed": False}
    now = datetime.now(UTC).isoformat()
    ended = {"status": "cancelled", "completed_at": now, "error_message": "The scan was cancelled"}
    await db.scans.update_one({"id": scan_id}, {"$set": ended})
    # Stops a live scan in this process now; one in another worker sees the status at its next checkpoint.
    signalled = request_cancel(scan_id)
    if scan.get("pull_request"):
        background_tasks.add_task(publish_ended, db, git, scan)
    if (scan.get("job") or {}).get("kind") == "repository":
        await db.repositories.update_one({"id": scan["repo_id"]}, {"$set": {"scan_status": "cancelled"}})
    await db.scan_jobs.update_many({"scan_id": scan_id}, {"$set": {"status": "cancelled"}})
    return {"scan_id": scan_id, "status": "cancelled", "changed": True, "traffic_stopped": signalled}


@router.post("/scans/{scan_id}/verify")
async def verify_scan_findings(
    scan_id: str,
    payload: VerifyFindingRequest,
    background_tasks: BackgroundTasks,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    if payload.verification_mode != "non_destructive":
        raise HTTPException(status_code=400, detail="Only non_destructive verification is permitted")

    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    repo = await db.repositories.find_one({"id": scan.get("repo_id")}, {"_id": 0}) or {"id": scan.get("repo_id")}
    await _enforce_production_approval(
        db,
        repo,
        claimed_environment=payload.environment,
        authorization_id=payload.authorization_id,
        action="verify",
    )

    await db.vulnerabilities.update_many(
        {"scan_id": scan_id, "id": {"$in": payload.finding_ids}},
        {"$set": pending_recheck(payload.verification_mode)},
    )
    background_tasks.add_task(
        execute_non_destructive_verification,
        db,
        scan_id=scan_id,
        finding_ids=payload.finding_ids,
    )
    return {
        "scan_id": scan_id,
        "queued_finding_ids": payload.finding_ids,
        "verification_mode": payload.verification_mode,
        "status": "pending_validation",
    }


@router.get("/repositories/{repo_id}/attack-surface")
async def get_attack_surface(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    latest_scan = await db.scans.find_one(
        {"repo_id": repo_id, "scan_type": None},
        {"_id": 0, "id": 1, "status": 1, "security_score": 1, "vulnerabilities_count": 1},
    )
    return {
        "repo_id": repo_id,
        "name": repo.get("name"),
        "target_url": repo.get("target_url") or repo.get("dast_url"),
        "openapi_url": repo.get("openapi_url"),
        "exposure": repo.get("exposure", "internal"),
        "latest_scan": latest_scan,
    }


@router.get("/scans/detail/{scan_id}/attack-chains")
async def get_scan_attack_chains(scan_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if "attack_chains" in scan:
        return {"scan_id": scan_id, "attack_chains": scan["attack_chains"]}
    vulns = await db.vulnerabilities.find({**{"scan_id": scan_id}, **CONFIRMED_QUERY}, {"_id": 0}).to_list(10000)
    chains = correlate_attack_chains(vulns, discovered_endpoints=scan.get("discovered_endpoints"))
    return {"scan_id": scan_id, "attack_chains": chains}


@router.get("/repositories/{repo_id}/attack-chains")
async def get_repo_attack_graph(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    return await correlate_repo_attack_graph(db, repo_id)
