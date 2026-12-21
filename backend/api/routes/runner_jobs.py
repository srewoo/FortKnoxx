"""Dispatch a scan to a private runner (SIE spec §4.2, §7.2 ``execution.runner``).

Until this existed nothing in production created ``scan_jobs``, so enrolled
runners had no work to claim. Operators (API-token auth) enqueue; runners
(runner-token auth, see ``runners.py``) claim, verify the signed envelope,
execute, and post results.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from services.audit_writer import record_audit
from services.scan_profiles import UnknownProfileError, get_profile
from services.scan_state import ScanState

router = APIRouter(tags=["runners"])

_NAME = r"^[a-z0-9][a-z0-9_.-]{0,63}$"


class RunnerJobRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    network_zone: str = Field(default="internal", pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    data_handling: Literal["metadata_only", "local_only", "full"] = "metadata_only"
    profile: Literal["quick", "standard", "comprehensive"] | None = None
    required_scanners: list[str] = Field(default_factory=list, max_length=32)
    required_capabilities: list[str] = Field(default_factory=lambda: ["repository"], max_length=16)
    branch: str | None = Field(default=None, max_length=255)
    commit_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{7,40}$")


def _validate_names(values: list[str], field: str) -> list[str]:
    bad = [v for v in values if not re.match(_NAME, v)]
    if bad:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Invalid {field}: {bad[:3]}")
    return sorted(set(values))


@router.post("/scans/{repo_id}/runner-job", status_code=status.HTTP_201_CREATED)
async def enqueue_runner_job(repo_id: str, payload: RunnerJobRequest, db=Depends(deps.get_db)) -> dict[str, Any]:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    scanners = _validate_names(payload.required_scanners, "required_scanners")
    if payload.profile:
        try:
            scanners = sorted(set(scanners) | set(get_profile(payload.profile).required_scanners))
        except UnknownProfileError as exc:  # pragma: no cover - Literal already restricts it
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    capabilities = _validate_names(payload.required_capabilities, "required_capabilities")

    now = datetime.now(UTC).isoformat()
    scan_id, job_id = str(uuid.uuid4()), f"job_{uuid.uuid4().hex}"
    # The runner clones the repository itself, inside the private network; the
    # envelope carries the location, never the stored access token.
    target = {
        "type": "repository",
        "repository_url": repo.get("url"),
        "branch": payload.branch or repo.get("branch"),
        "commit_sha": payload.commit_sha,
    }
    await db.scans.insert_one(
        {
            "id": scan_id,
            "repo_id": repo_id,
            "status": ScanState.QUEUED.value,
            "started_at": now,
            "execution": "runner",
            "profile": payload.profile,
            "data_handling": payload.data_handling,
        }
    )
    job = {
        "id": job_id,
        "scan_id": scan_id,
        "repo_id": repo_id,
        "status": "queued",
        "created_at": now,
        "network_zone": payload.network_zone,
        "data_handling": payload.data_handling,
        "required_scanners": scanners,
        "required_capabilities": capabilities,
        "target": target,
    }
    await db.scan_jobs.insert_one(dict(job))
    await record_audit(
        action="runner_job.enqueued",
        target_type="scan_job",
        target_id=job_id,
        diff={"repo_id": repo_id, "zone": payload.network_zone, "scanners": scanners},
    )
    return {
        "scan_id": scan_id,
        "job_id": job_id,
        "status": "queued",
        "status_url": f"/api/scans/detail/{scan_id}",
        "job": job,
    }
