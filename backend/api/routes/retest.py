"""Fix-and-retest route (PRD F15 step 4, task 4.8).

``POST /repositories/{repo_id}/retest`` re-runs the proof tests of open confirmed findings after a
fix. Every lookup is scoped by ``repo_id``; production write retests need a ``verify`` approval.
"""

from __future__ import annotations

import logging
import uuid
from collections import Counter
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from engines.api_testing.credential_store import CredentialStoreUnavailable, FernetCipher
from engines.api_testing.scan_support import scan_http_client
from services.audit_writer import record_audit
from services.retest import retest_findings

router = APIRouter(tags=["retest"])
logger = logging.getLogger(__name__)


class RetestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_ids: list[str] | None = Field(default=None, max_length=200)
    authorization_id: str | None = Field(default=None, max_length=128)


def repo_client_factory(repo: dict[str, Any]) -> httpx.AsyncClient:
    """Guarded client for one retest run: registered target host only, pinned DNS, rate-limited."""
    target = repo.get("target_url") or repo.get("dast_url") or ""
    if not (urlparse(str(target)).hostname or ""):
        raise HTTPException(status.HTTP_409_CONFLICT, "Repository has no registered target URL")
    return scan_http_client(f"retest-{uuid.uuid4().hex[:12]}", str(target),
                            allow_private=bool(repo.get("allow_private_dast")))


@router.post("/repositories/{repo_id}/retest")
async def retest(repo_id: str, payload: RetestRequest, db=Depends(deps.get_db)) -> dict[str, Any]:
    if not await db.repositories.find_one({"id": repo_id}, {"_id": 0, "id": 1}):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    try:
        cipher = FernetCipher()
    except CredentialStoreUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    results = await retest_findings(db, repo_id, payload.finding_ids, client_factory=repo_client_factory,
                                    cipher=cipher, authorization_id=payload.authorization_id, actor="api")
    if results and all(r["outcome"] == "refused" for r in results):
        raise HTTPException(status.HTTP_403_FORBIDDEN, results[0]["reason"])
    summary = dict(Counter(r["outcome"] for r in results))
    await record_audit(action="finding.retested", target_type="repository", target_id=repo_id,
                       diff={"summary": summary, "finding_ids": [r["finding_id"] for r in results]})
    return {"results": results, "summary": summary}
