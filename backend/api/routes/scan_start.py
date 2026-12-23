"""POST /scans/{repo_id}: clone a repository and start a background scan."""

from __future__ import annotations

import logging

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from api import deps
from api.schemas import Scan
from services.git_tokens import clone_token
from services.scan_categories import UnknownCategoryError, parse_categories, required_for
from services.scan_pipeline import clone_repository, process_scan_with_timeout
from services.scan_profiles import UnknownProfileError
from services.scan_profiles import get_profile as get_scan_profile
from services.scan_state import ScanState
from services.stored_secrets import UnreadableSecretError

router = APIRouter(tags=["scans"])
logger = logging.getLogger(__name__)


def _scan_plan(tier: str, profile: str | None, categories: str | None):
    """Resolve tier, required scanners, time limit and categories; 400 on bad input."""
    try:
        scan_categories = parse_categories(categories)
    except UnknownCategoryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    required: tuple[str, ...] = ()
    timeout_override: int | None = None
    if profile:
        try:
            scan_profile = get_scan_profile(profile)
        except UnknownProfileError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        tier = scan_profile.tier
        required = scan_profile.required_scanners
        timeout_override = scan_profile.max_duration_minutes * 60
    # The scanners a category needs also define "complete" for this scan.
    required = tuple(sorted(set(required) | set(required_for(scan_categories))))
    return tier, required, timeout_override, scan_categories


@router.post("/scans/{repo_id}")
async def start_scan(
    repo_id: str,
    background_tasks: BackgroundTasks,
    tier: str = "auto",
    profile: str | None = None,
    categories: str | None = None,
    db=Depends(deps.get_db),
    git=Depends(deps.get_git_integration),
):
    """Start a security scan for a repository.

    ``tier``: ``fast`` (secrets, linters, Semgrep/Bandit/ESLint), ``deep``
    (full sweep incl. DAST and runtime probes) or ``auto`` (fast for small
    diffs, deep for large/release branches). ``profile`` (quick | standard |
    comprehensive, see GET /api/policies) overrides ``tier`` and adds required
    scanners, a time limit and the release-gate policy.
    """
    tier, required, timeout_override, scan_categories = _scan_plan(tier, profile, categories)
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    try:
        token = await clone_token(git, repo)
    except UnreadableSecretError as exc:
        raise HTTPException(status_code=409, detail=f"{exc}. Remove the repository and add it again") from exc
    scan = Scan(repo_id=repo_id, profile=profile)
    scan_doc = scan.model_dump()
    scan_doc["started_at"] = scan_doc["started_at"].isoformat()
    await db.scans.insert_one(scan_doc)
    await db.repositories.update_one({"id": repo_id}, {"$set": {"scan_status": "scanning"}})

    # Always the latest code. A folder per scan, so overlapping scans of one
    # repository can't delete each other's files.
    repo_path = await clone_repository(repo["url"], token, repo.get("branch"), f"{repo_id}-{scan.id[:8]}")
    if not repo_path:
        await db.scans.update_one(
            {"id": scan.id},
            {
                "$set": {
                    "status": ScanState.FAILED.value,
                    "error_message": "Failed to clone repository",
                }
            },
        )
        await db.repositories.update_one({"id": repo_id}, {"$set": {"scan_status": ScanState.FAILED.value}})
        raise HTTPException(
            status_code=502,
            detail="Failed to clone repository. Check that its Git token still works and the branch exists",
        )

    background_tasks.add_task(
        process_scan_with_timeout,
        db,
        repo_id,
        scan.id,
        repo_path,
        tier=tier,
        required_scanners=required,
        timeout_override=timeout_override,
        categories=scan_categories,
    )
    return {
        "scan_id": scan.id,
        "status": ScanState.QUEUED.value,
        "tier": tier,
        "profile": profile,
        "categories": list(scan_categories),
        "status_url": f"/api/scans/detail/{scan.id}",
        "message": "Scan initiated successfully",
    }
