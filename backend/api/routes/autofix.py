"""Autofix endpoint — generates a unified diff that fixes a finding.

Why a separate route from the existing AI-fix recommendation endpoint:
  • The legacy endpoint returns markdown advice. UIs that already render
    markdown still work.
  • This endpoint returns a structured ``AutofixResult``: the unified diff
    and ``verification``, the record of what was checked about it — what the
    future "Apply fix" button needs.

Both endpoints can coexist; this one is additive.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from api import deps
from services.autofix import generate_autofix
from services.finding_store import locate
from services.fix_pr import proposals
from services.git_tokens import clone_token
from services.scan_pipeline import CloneError, clone_repository
from services.scan_pipeline.persist import cleanup
from services.stored_secrets import UnreadableSecretError

router = APIRouter(tags=["autofix"])
logger = logging.getLogger(__name__)


class AutofixRequest(BaseModel):
    vulnerability_id: str
    # Removed: a caller could point this at any directory on the server and have
    # its files sent to the LLM. The server now makes its own checkout.
    repo_path: None = None
    provider: str | None = None
    model: str | None = None


async def _scanned_ref(db, finding: dict, repo: dict) -> str | None:
    """The commit the finding is about: its line numbers may be wrong in any other."""
    scan = await db.scans.find_one({"id": finding.get("scan_id")}, {"_id": 0, "commit_sha": 1}) or {}
    return scan.get("commit_sha") or repo.get("branch")


@router.post("/autofix")
async def create_autofix(
    payload: AutofixRequest,
    db=Depends(deps.get_db),
    git=Depends(deps.get_git_integration),
    orchestrator=Depends(deps.get_llm_orchestrator),
):
    """Generate (or fetch from cache) a unified diff for a finding."""
    if orchestrator is None:
        raise HTTPException(status_code=503, detail="LLM orchestrator not configured")

    located = await locate(db, {"id": payload.vulnerability_id})
    if not located:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    finding = located[1]
    repo = await db.repositories.find_one({"id": finding.get("repo_id")}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")

    # Scans delete their checkout, so clone again under a name no scan uses.
    try:
        token = await clone_token(git, repo)
    except UnreadableSecretError as exc:
        raise HTTPException(status_code=409, detail=f"{exc}. Remove the repository and add it again") from exc
    try:
        checkout = await clone_repository(
            repo["url"],
            token,
            await _scanned_ref(db, finding, repo),
            f"{repo['id']}-fix-{uuid.uuid4().hex[:8]}",
        )
    except CloneError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    try:
        result = await generate_autofix(
            finding,
            repo_path=checkout,
            db=db,
            orchestrator=orchestrator,
            provider=payload.provider or await orchestrator.default_provider(),
            model=payload.model,
        )
        shown = await proposals.remember(db, finding, result, checkout)
    finally:
        cleanup(checkout)
    await db[located[0]].update_one(
        {"id": finding["id"]}, {"$set": {"fix_verification": result.verification}}
    )
    return asdict(result) | (shown or {})
