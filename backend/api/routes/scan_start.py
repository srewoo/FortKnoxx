"""POST /scans/{repo_id} and /scans/{repo_id}/diff: queue a scan of a repository or a pull request."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from api.schemas import Scan
from services import engagement
from services.git_tokens import clone_token
from services.pull_requests.enqueue import enqueue_pull_request
from services.pull_requests.manual import is_same_commit
from services.scan_categories import UnknownCategoryError, parse_categories, required_for
from services.scan_pipeline.repo_clone import CloneError
from services.scan_profiles import UnknownProfileError
from services.scan_profiles import get_profile as get_scan_profile
from services.scan_queue import new_job
from services.scan_state import ScanState
from services.stored_secrets import UnreadableSecretError

router = APIRouter(tags=["scans"])
logger = logging.getLogger(__name__)


class DiffScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base: str | None = Field(
        default=None, max_length=255, description="Target branch; default: the repository's"
    )
    branch: str | None = Field(default=None, max_length=255, description="Branch with the changes")
    commit_sha: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{40}$", description="Commit with the changes"
    )
    pull_request: int | None = Field(default=None, ge=1, description="Report the result on this pull request")
    profile: str | None = Field(default=None, max_length=64)


def _profile(name: str):
    try:
        return get_scan_profile(name)
    except UnknownProfileError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _scan_plan(tier: str, profile: str | None, categories: str | None):
    """Resolve tier, required scanners, time limit and categories; 400 on bad input."""
    try:
        scan_categories = parse_categories(categories)
    except UnknownCategoryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    required: tuple[str, ...] = ()
    timeout_override: int | None = None
    if profile:
        scan_profile = _profile(profile)
        tier = scan_profile.tier
        required = scan_profile.required_scanners
        timeout_override = scan_profile.max_duration_minutes * 60
    # The scanners a category needs also define "complete" for this scan.
    required = tuple(sorted(set(required) | set(required_for(scan_categories))))
    return tier, required, timeout_override, scan_categories


async def _repo_with_readable_token(db, git, repo_id: str) -> dict:
    """404 without the repository, 409 if its token can't be decrypted: both are certain already now."""
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    try:
        await clone_token(git, repo)
    except UnreadableSecretError as exc:
        raise HTTPException(status_code=409, detail=f"{exc}. Remove the repository and add it again") from exc
    return repo


@router.post("/scans/{repo_id}")
async def start_scan(
    repo_id: str,
    tier: str = "auto",
    profile: str | None = None,
    categories: str | None = None,
    db=Depends(deps.get_db),
    git=Depends(deps.get_git_integration),
):
    """Queue a security scan of the latest code of a repository.

    ``tier``: ``fast`` (secrets, linters, Semgrep/Bandit/ESLint), ``deep``
    (full sweep incl. DAST and runtime probes) or ``auto`` (fast for small
    diffs, deep for large/release branches). ``profile`` (quick | standard |
    comprehensive, see GET /api/policies) overrides ``tier`` and adds required
    scanners, a time limit and the release-gate policy.
    """
    tier, required, timeout_override, scan_categories = _scan_plan(tier, profile, categories)
    repo = await _repo_with_readable_token(db, git, repo_id)
    scan = Scan.new_code_scan(repo_id=repo_id, profile=profile)
    scan_doc = scan.model_dump()
    scan_doc["engagement"] = engagement.for_repository(
        repo, options={"tier": tier, "profile": profile, "categories": list(scan_categories)}
    )
    scan_doc["started_at"] = scan_doc["started_at"].isoformat()
    scan_doc["job"] = new_job(
        "repository",
        tier=tier,
        required=list(required),
        timeout_s=timeout_override,
        categories=list(scan_categories),
    )
    # First the repository: once the scan is stored, a worker may already be done with it.
    await db.repositories.update_one({"id": repo_id}, {"$set": {"scan_status": "scanning"}})
    await db.scans.insert_one(scan_doc)
    return {
        "scan_id": scan.id,
        "status": ScanState.QUEUED.value,
        "tier": tier,
        "profile": profile,
        "categories": list(scan_categories),
        "status_url": f"/api/scans/detail/{scan.id}",
        "message": "Scan queued",
    }


async def _refuse_empty_diff(git, repo: dict, payload: DiffScanRequest) -> None:
    """Comparing a commit with itself finds nothing and would pass whatever is in it."""
    if not repo.get("url"):
        return
    base = payload.base or repo.get("branch") or "main"
    head = payload.commit_sha or payload.branch
    if await is_same_commit(repo["url"], await clone_token(git, repo), base, head):
        raise HTTPException(
            status_code=400, detail="base and head are the same commit, so there is nothing to check"
        )


@router.post("/scans/{repo_id}/diff")
async def start_diff_scan(
    repo_id: str,
    payload: DiffScanRequest,
    db=Depends(deps.get_db),
    git=Depends(deps.get_git_integration),
):
    """Queue a scan that reports only what a branch or pull request changes."""
    if not (payload.branch or payload.commit_sha):
        raise HTTPException(status_code=400, detail="Name the branch or commit_sha with the changes")
    if payload.profile:
        _profile(payload.profile)
    repo = await _repo_with_readable_token(db, git, repo_id)
    try:
        await _refuse_empty_diff(git, repo, payload)
        scan_id, _is_new = await enqueue_pull_request(
            db,
            repo,
            base_ref=payload.base,
            head_ref=payload.branch,
            head_sha=payload.commit_sha,
            number=payload.pull_request,
            profile=payload.profile,
        )
    except CloneError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "scan_id": scan_id,
        "repo_id": repo_id,
        "status": ScanState.QUEUED.value,
        "scan_type": "pull_request",
        "status_url": f"/api/scans/detail/{scan_id}",
    }
