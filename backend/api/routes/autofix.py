"""Autofix endpoint — generates a unified diff that fixes a finding.

Why a separate route from the existing AI-fix recommendation endpoint:
  • The legacy endpoint returns markdown advice. UIs that already render
    markdown still work.
  • This endpoint returns a structured ``AutofixResult`` with a verified
    unified diff and a ``applies_cleanly`` flag — what the future
    "Apply fix" button needs.

Both endpoints can coexist; this one is additive.
"""

from __future__ import annotations

import logging
import shutil
import uuid
from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from api import deps
from services.autofix import generate_autofix
from services.git_tokens import clone_token
from services.scan_pipeline import clone_repository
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

    finding = await db.vulnerabilities.find_one({"id": payload.vulnerability_id}, {"_id": 0})
    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    repo = await db.repositories.find_one({"id": finding.get("repo_id")}, {"_id": 0})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")

    # Scans delete their checkout, so clone again under a name no scan uses.
    try:
        token = await clone_token(git, repo)
    except UnreadableSecretError as exc:
        raise HTTPException(status_code=409, detail=f"{exc}. Remove the repository and add it again") from exc
    checkout = await clone_repository(
        repo["url"],
        token,
        repo.get("branch"),
        f"{repo['id']}-fix-{uuid.uuid4().hex[:8]}",
    )
    if not checkout:
        raise HTTPException(status_code=502, detail="Failed to clone repository")
    try:
        result = await generate_autofix(
            finding,
            repo_path=checkout,
            db=db,
            orchestrator=orchestrator,
            provider=payload.provider or await orchestrator.default_provider(),
            model=payload.model,
        )
    finally:
        shutil.rmtree(checkout, ignore_errors=True)
    return asdict(result)
