"""Repository CRUD routes (read + delete).

Extracted from server.py during Phase 1.5. Notes:

- ``GET /repositories`` enriches each repo with the *latest finished*
  scan's headline numbers so the frontend dashboard can render without
  a second round-trip per repo.
- ``DELETE /repositories/{id}`` consolidates two previously-duplicate
  handlers in server.py — one for vanilla repos, one for git-integration
  repos. The merged handler removes from both stores, deletes
  associated scans, vulnerabilities, quality issues, and compliance
  issues. Idempotent: 404 only when neither store knows the id.
- ``POST /repositories`` registers through the Git integration service
  and mirrors the repo into the main collection for the dashboard.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from api import deps
from api.schemas import Repository
from services import browser_identity, target_ownership
from services.audit_writer import record_audit
from services.git_tokens import connection_for_url, git_host
from services.live_authorization import LiveScanRefused
from services.notify.cleanup import forget_repository
from services.request_shapes import delete_request_data
from services.stored_secrets import CredentialStoreUnavailable, seal
from services.target_registration import register_target, require_delete_permission
from settings.models import AddRepositoryRequest

router = APIRouter(tags=["repositories"])
logger = logging.getLogger(__name__)


# The stored git access token is write-only: it never leaves the server.
@router.get("/repositories", response_model=list[Repository], response_model_exclude={"__all__": {"access_token"}})
async def list_repositories(db=Depends(deps.get_db)) -> list[dict]:
    repos = await db.repositories.find({}, {"_id": 0}).to_list(1000)
    for repo in repos:
        if isinstance(repo.get("created_at"), str):
            repo["created_at"] = datetime.fromisoformat(repo["created_at"])

        latest_scan = await db.scans.find_one(
            {
                "repo_id": repo["id"],
                "status": {"$in": ["completed", "partial"]},
                "scan_type": None,
            },
            {
                "_id": 0,
                "security_score": 1,
                "vulnerabilities_count": 1,
                "critical_count": 1,
                "high_count": 1,
            },
            sort=[("started_at", -1)],
        )
        if latest_scan:
            repo["security_score"] = latest_scan.get("security_score", 0)
            repo["vulnerabilities_count"] = latest_scan.get("vulnerabilities_count", 0)
            repo["critical_count"] = latest_scan.get("critical_count", 0)
            repo["high_count"] = latest_scan.get("high_count", 0)
        else:
            repo["security_score"] = None
            repo["vulnerabilities_count"] = 0
            repo["critical_count"] = 0
            repo["high_count"] = 0
    return repos


@router.get("/repositories/{repo_id}", response_model=Repository, response_model_exclude={"access_token"})
async def get_repository(
    repo_id: str,
    db=Depends(deps.get_db),
) -> dict:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    if isinstance(repo.get("created_at"), str):
        repo["created_at"] = datetime.fromisoformat(repo["created_at"])
    return repo


class DastTargetRequest(BaseModel):
    target_url: str = Field(min_length=8, max_length=2048)
    # Left out: the stored value stays.
    allow_private: bool | None = None
    openapi_url: str | None = Field(default=None, max_length=2048)
    # Production targets need a stored approval for every DAST/verify run.
    # Left out: the stored value stays; a new target without one is production.
    environment: Literal["development", "staging", "production"] | None = None


@router.get("/repositories/{repo_id}/dast-target")
async def get_dast_target(repo_id: str, db=Depends(deps.get_db)) -> dict:
    """The live application of a repository, as registered; ``target_url`` is null without one."""
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    return {
        "repo_id": repo_id,
        "target_url": repo.get("target_url"),
        "allow_private_dast": bool(repo.get("allow_private_dast")),
        "openapi_url": repo.get("openapi_url"),
        "target_environment": repo.get("target_environment"),
        "browser": browser_identity.switched_on(),
        # Resolves the host, so it runs off the event loop.
        "verification": await asyncio.to_thread(target_ownership.view, repo, repo.get("target_url")),
    }


@router.put("/repositories/{repo_id}/dast-target")
async def set_dast_target(
    repo_id: str,
    payload: DastTargetRequest,
    db=Depends(deps.get_db),
) -> dict:
    """Register the live URL that DAST scans of this repository may hit.

    Without this the DAST guard compared every target against the repo's
    git host (github.com) and rejected all real applications.
    """
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    try:
        update = await register_target(
            db, repo, target_url=payload.target_url, openapi_url=payload.openapi_url,
            environment=payload.environment, allow_private=payload.allow_private,
        )  # fmt: skip
    except LiveScanRefused as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return {"repo_id": repo_id, **update}


async def _refuse_protected_delete(db, repo_id: str) -> None:
    try:
        require_delete_permission(await db.repositories.find_one({"id": repo_id}, {"_id": 0}))
    except LiveScanRefused as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.delete("/repositories/{repo_id}")
async def delete_repository(
    repo_id: str,
    db=Depends(deps.get_db),
    git_integration=Depends(deps.get_git_integration),
) -> dict:
    found_in_main = False
    found_in_git = False

    await _refuse_protected_delete(db, repo_id)

    main_result = await db.repositories.delete_one({"id": repo_id})
    if main_result.deleted_count > 0:
        found_in_main = True

    try:
        git_result = await git_integration.remove_repository(repo_id)
        if isinstance(git_result, dict) and git_result.get("success"):
            found_in_git = True
    except Exception as exc:  # noqa: BLE001 — surface as warning, continue cascade.
        logger.warning("Git integration removal failed for %s: %s", repo_id, exc)

    if not (found_in_main or found_in_git):
        raise HTTPException(status_code=404, detail="Repository not found")

    scans = await db.scans.find({"repo_id": repo_id}, {"id": 1}).to_list(1000)
    scan_ids = [scan["id"] for scan in scans]
    if scan_ids:
        await db.vulnerabilities.delete_many({"scan_id": {"$in": scan_ids}})
        await db.quality_issues.delete_many({"scan_id": {"$in": scan_ids}})
        await db.compliance_issues.delete_many({"scan_id": {"$in": scan_ids}})
    await db.scans.delete_many({"repo_id": repo_id})
    await db.vulnerabilities.delete_many({"repo_id": repo_id})
    await db.pull_request_findings.delete_many({"repo_id": repo_id})
    await delete_request_data(db, repo_id)
    await forget_repository(db, repo_id)
    for name in ("hidden_findings", "access_policies", "access_policy_drafts", "access_results",
                 "test_reports", "pentest_requests", "fix_proposals", "fix_pull_requests"):
        await db[name].delete_many({"repo_id": repo_id})

    logger.info("Deleted repository %s and all associated data", repo_id)

    await record_audit(
        action="repository.deleted",
        target_type="repository",
        target_id=repo_id,
        diff={
            "found_in_main": found_in_main,
            "found_in_git": found_in_git,
            "cascaded_scans": len(scan_ids),
        },
    )

    return {"success": True, "message": "Repository deleted successfully"}


async def _register_with_integration(git, request: AddRepositoryRequest) -> dict:
    # Public repos and repos with a caller-supplied token skip the stored integration token.
    if request.is_public or request.access_token:
        return await git.add_public_repository(
            provider=request.provider, repo_url=request.repo_url, auto_scan=request.auto_scan,
            branch=request.branch, access_token=request.access_token,
        )
    connection = await connection_for_url(git, request.repo_url)
    if connection is None:
        host = git_host(request.repo_url) or "this URL"
        return {
            "success": False,
            "error": f"No saved Git connection for {host}. Add one in Settings, or enter an access token",
        }
    return await git.add_repository(
        provider=connection.provider, repo_url=request.repo_url, auto_scan=request.auto_scan,
        branch=request.branch, integration_name=connection.name,
    )


@router.post("/repositories")
async def add_repository(
    request: AddRepositoryRequest,
    db=Depends(deps.get_db),
    git=Depends(deps.get_git_integration),
) -> dict:
    """Add a repository for scanning (public, or private with a token)."""
    try:
        sealed_token = seal(request.access_token)
    except CredentialStoreUnavailable as exc:
        raise HTTPException(
            status_code=503,
            detail="Tokens can't be stored safely: set ENCRYPTION_MASTER_KEY on the server and restart it",
        ) from exc
    result = await _register_with_integration(git, request)
    if not result["success"]:
        raise HTTPException(status_code=400, detail=result.get("error"))
    repo_data = result.get("repository") or {}
    if repo_data:
        # Mirror into the main collection so the dashboard lists it.
        main_repo = Repository(
            id=repo_data.get("repo_id"),
            name=repo_data.get("name"),
            url=repo_data.get("clone_url"),
            branch=repo_data.get("default_branch", "main"),
            security_score=None,
            access_token=sealed_token,
        )
        doc = main_repo.model_dump()
        doc["created_at"] = doc["created_at"].isoformat()
        doc["provider"] = repo_data.get("provider")
        doc["full_name"] = repo_data.get("full_name")
        doc["added_via"] = repo_data.get("added_via", "git_integration")
        await db.repositories.update_one({"id": main_repo.id}, {"$set": doc}, upsert=True)
    return result
