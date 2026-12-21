"""Read-side scan routes (list, get, delete).

Extracted from server.py during Phase 1.5. The mutating endpoint that
kicks off a new scan (`POST /scans/{repo_id}`) is **not** moved yet —
it depends on the in-progress scan orchestrator, repo cloner, and
background-task plumbing. Phase 1.6 will extract those services and
move the POST handler with them.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, Field

from api import deps
from engines.triage.evidence_gate import CONFIRMED_QUERY
from api.schemas import Scan
from services.approvals import ApprovalError, require_approval
from services.attack_chain import correlate_attack_chains, correlate_repo_attack_graph
from services.coverage_ledger import build_coverage_ledger
from services.dast_orchestrator import run_dast_scan
from services.recon_guard import validate_nuclei_templates
from services.release_gate import DEFAULT_POLICY
from services.scan_state import ScanState, is_terminal, normalize_status, scanner_runs_from_details
from services.target_guard import TargetGuardError, verify_registered_dast_target
from services.verify_sandbox import execute_non_destructive_verification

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
    db=Depends(deps.get_db),
) -> list[dict]:
    scans = await db.scans.find({"repo_id": repo_id}, {"_id": 0}).sort("started_at", -1).to_list(1000)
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
    # Cascade — the same triplet that the repository delete cascades.
    await db.vulnerabilities.delete_many({"scan_id": scan_id})
    await db.quality_issues.delete_many({"scan_id": scan_id})
    await db.compliance_issues.delete_many({"scan_id": scan_id})
    return {"message": "Scan deleted successfully"}


class GuardedDastScanRequest(BaseModel):
    target_url: str | None = None
    profile: str = "safe"
    allow_private: bool = False
    max_crawl_pages: int = Field(default=100, ge=1, le=1000)
    auth_config: dict[str, Any] | None = None
    secondary_auth_config: dict[str, Any] | None = None
    probe_paths: list[str] | None = None
    enable_zap: bool = False
    enable_nuclei: bool = False
    enable_schemathesis: bool = False
    enable_dom_xss: bool = False
    enable_nosql: bool = False
    enable_jwt_tampering: bool = False
    enable_write_access: bool = False
    enable_access_suite: bool = False
    admin_auth_config: dict[str, Any] | None = None
    nuclei_templates: list[str] | None = None
    # Required when the registered target is a production environment.
    authorization_id: str | None = None


class VerifyFindingRequest(BaseModel):
    finding_ids: list[str]
    verification_mode: str = "non_destructive"
    environment: str = "staging"
    authorization_id: str | None = None


class DiffScanRequest(BaseModel):
    branch: str | None = None
    commit_sha: str | None = None
    changed_files: list[str] = []


class ApiScanRequest(BaseModel):
    openapi_url: str | None = None
    target_url: str | None = None
    allow_private: bool = False
    auth_config: dict[str, Any] | None = None
    # A second user: Schemathesis runs once per configured identity.
    secondary_auth_config: dict[str, Any] | None = None
    enable_schemathesis: bool = True


class ReconScanRequest(BaseModel):
    target_url: str | None = None
    templates: list[str] | None = None
    allow_private: bool = False


@router.get("/scans/detail/{scan_id}/coverage")
async def get_scan_coverage(
    scan_id: str,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.get("coverage_ledger"):
        return scan["coverage_ledger"]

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
    return build_coverage_ledger(
        scan_id=scan_id,
        repo_id=scan.get("repo_id", "unknown"),
        tier=scan.get("tier", "auto"),
        scanner_runs=scanner_runs,
        findings=vulns,
        completeness=_completeness_from_status(scan.get("status")),
    )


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


@router.post("/scans/{repo_id}/dast")
async def start_guarded_dast_scan(
    repo_id: str,
    payload: GuardedDastScanRequest,
    background_tasks: BackgroundTasks,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    try:
        repo, verified_url = await verify_registered_dast_target(
            db,
            repo_id,
            payload.target_url,
            allow_private=payload.allow_private,
        )
        if payload.enable_nuclei:
            validate_nuclei_templates(payload.nuclei_templates)
    except TargetGuardError as exc:
        msg = str(exc)
        status_code = 404 if "not registered" in msg else 400
        raise HTTPException(status_code=status_code, detail=msg) from exc
    await _enforce_production_approval(
        db, repo, claimed_environment=None, authorization_id=payload.authorization_id, action="dast"
    )

    scan_id = str(uuid.uuid4())
    scan_doc = {
        "id": scan_id,
        "repo_id": repo["id"],
        "status": "queued",
        "scan_type": "dast",
        "target_url": verified_url,
        "profile": payload.profile,
        "started_at": datetime.now(UTC).isoformat(),
    }
    await db.scans.insert_one(scan_doc)
    background_tasks.add_task(
        run_dast_scan,
        db,
        scan_id=scan_id,
        repo_id=repo["id"],
        target_url=verified_url,
        scan_type="dast",
        profile=payload.profile,
        max_crawl_pages=payload.max_crawl_pages,
        auth_config=payload.auth_config,
        secondary_auth_config=payload.secondary_auth_config,
        probe_paths=payload.probe_paths,
        enable_zap=payload.enable_zap,
        enable_nuclei=payload.enable_nuclei,
        enable_schemathesis=payload.enable_schemathesis,
        enable_dom_xss=payload.enable_dom_xss,
        enable_nosql=payload.enable_nosql,
        enable_jwt_tampering=payload.enable_jwt_tampering,
        enable_write_access=payload.enable_write_access,
        enable_access_suite=payload.enable_access_suite,
        admin_auth_config=payload.admin_auth_config,
        templates=payload.nuclei_templates,
        openapi_url=repo.get("openapi_url"),
        allow_private=payload.allow_private,
    )
    return {
        "scan_id": scan_id,
        "repo_id": repo["id"],
        "status": "queued",
        "target_url": verified_url,
        "profile": payload.profile,
    }


async def _enforce_production_approval(
    db: Any,
    repo: dict[str, Any],
    *,
    claimed_environment: str | None,
    authorization_id: str | None,
    action: str,
) -> None:
    """Production needs a stored approval, whatever environment the client claims.

    The repository's registered ``target_environment`` wins over the request
    body, so a caller cannot label a production target "staging" to skip it.
    """
    registered = repo.get("target_environment")
    if "production" not in {registered, claimed_environment}:
        return
    try:
        await require_approval(
            db, authorization_id, repo_id=repo["id"], environment="production", action=action
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if is_terminal(scan.get("status")):
        return {"scan_id": scan_id, "status": normalize_status(scan.get("status")).value, "changed": False}
    await db.scans.update_one({"id": scan_id}, {"$set": {"status": "cancelled"}})
    await db.scan_jobs.update_many({"scan_id": scan_id}, {"$set": {"status": "cancelled"}})
    return {"scan_id": scan_id, "status": "cancelled", "changed": True}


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
        {"$set": {"validation_status": "pending_validation", "verification_mode": payload.verification_mode}},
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


@router.post("/scans/{repo_id}/diff")
async def start_diff_scan(
    repo_id: str,
    payload: DiffScanRequest,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    scan_id = str(uuid.uuid4())
    await db.scans.insert_one(
        {
            "id": scan_id,
            "repo_id": repo_id,
            "status": "queued",
            "scan_type": "diff",
            "tier": "fast",
            "branch": payload.branch,
            "commit_sha": payload.commit_sha,
            "changed_files": payload.changed_files,
            "started_at": datetime.now(UTC).isoformat(),
        }
    )
    return {
        "scan_id": scan_id,
        "repo_id": repo_id,
        "status": "queued",
        "scan_type": "diff",
        "changed_files_count": len(payload.changed_files),
    }


@router.post("/scans/{repo_id}/api-scan")
async def start_api_scan(
    repo_id: str,
    payload: ApiScanRequest,
    background_tasks: BackgroundTasks,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    try:
        repo, verified_url = await verify_registered_dast_target(
            db,
            repo_id,
            payload.target_url,
            allow_private=payload.allow_private,
        )
    except TargetGuardError as exc:
        msg = str(exc)
        status_code = 404 if "not registered" in msg else 400
        raise HTTPException(status_code=status_code, detail=msg) from exc

    scan_id = str(uuid.uuid4())
    await db.scans.insert_one(
        {
            "id": scan_id,
            "repo_id": repo["id"],
            "status": "queued",
            "scan_type": "api_schemathesis",
            "target_url": verified_url,
            "openapi_url": payload.openapi_url,
            "started_at": datetime.now(UTC).isoformat(),
        }
    )
    background_tasks.add_task(
        run_dast_scan,
        db,
        scan_id=scan_id,
        repo_id=repo["id"],
        target_url=verified_url,
        scan_type="api_schemathesis",
        openapi_url=payload.openapi_url,
        auth_config=payload.auth_config,
        secondary_auth_config=payload.secondary_auth_config,
        enable_schemathesis=payload.enable_schemathesis,
        allow_private=payload.allow_private,
    )
    return {
        "scan_id": scan_id,
        "repo_id": repo["id"],
        "status": "queued",
        "scan_type": "api_schemathesis",
        "target_url": verified_url,
    }


@router.get("/repositories/{repo_id}/attack-surface")
async def get_attack_surface(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    latest_scan = await db.scans.find_one(
        {"repo_id": repo_id},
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


@router.post("/scans/{repo_id}/recon")
async def start_recon_scan(
    repo_id: str,
    payload: ReconScanRequest,
    background_tasks: BackgroundTasks,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    try:
        repo, verified_url = await verify_registered_dast_target(
            db,
            repo_id,
            payload.target_url,
            allow_private=payload.allow_private,
        )
        templates = validate_nuclei_templates(payload.templates)
    except TargetGuardError as exc:
        msg = str(exc)
        status_code = 404 if "not registered" in msg else 400
        raise HTTPException(status_code=status_code, detail=msg) from exc

    scan_id = str(uuid.uuid4())
    await db.scans.insert_one(
        {
            "id": scan_id,
            "repo_id": repo["id"],
            "status": "queued",
            "scan_type": "recon_nuclei",
            "target_url": verified_url,
            "templates": templates,
            "started_at": datetime.now(UTC).isoformat(),
        }
    )
    background_tasks.add_task(
        run_dast_scan,
        db,
        scan_id=scan_id,
        repo_id=repo["id"],
        target_url=verified_url,
        scan_type="recon_nuclei",
        templates=templates,
        allow_private=payload.allow_private,
    )
    return {
        "scan_id": scan_id,
        "repo_id": repo["id"],
        "status": "queued",
        "scan_type": "recon_nuclei",
        "target_url": verified_url,
        "templates": templates,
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
