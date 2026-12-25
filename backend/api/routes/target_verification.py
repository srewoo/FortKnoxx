"""Proof that the operator controls a repository's live target (``services.target_ownership``).

Needed by every live scan that does more than read a public host, so these
routes are always present.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from api import deps
from engines.api_testing.scan_support import scan_http_client
from services import target_ownership
from services.audit_writer import record_audit
from services.live_authorization import LiveScanRefused, registered_target

router = APIRouter(tags=["scans"])


async def _target(db: Any, repo_id: str) -> tuple[dict[str, Any], str]:
    try:
        return await registered_target(db, repo_id, None)
    except LiveScanRefused as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.post("/repositories/{repo_id}/target-verification")
async def issue_target_challenge(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    """Issue a new challenge; any earlier proof for this repository is dropped."""
    repo, url = await _target(db, repo_id)
    challenge = target_ownership.new_challenge(url)
    await db.repositories.update_one({"id": repo["id"]}, {"$set": {"target_verification": challenge}})
    return {"repo_id": repo["id"], "status": "unverified", **target_ownership.instructions(challenge, url)}


@router.post("/repositories/{repo_id}/target-verification/check")
async def check_target_challenge(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    repo, url = await _target(db, repo_id)
    challenge = repo.get("target_verification")
    if not challenge:
        raise HTTPException(status_code=409, detail="No challenge has been issued for this repository.")
    async with scan_http_client(
        f"verify-{repo['id']}", url, allow_private=bool(repo.get("allow_private_dast"))
    ) as client:
        proven = await target_ownership.check(client, url, challenge)
    if not proven:
        raise HTTPException(
            status_code=409, detail="The verification file was not found with the expected content."
        )
    verified = {**challenge, "verified_at": datetime.now(UTC).isoformat()}
    await db.repositories.update_one({"id": repo["id"]}, {"$set": {"target_verification": verified}})
    await record_audit(
        action="target.verified",
        target_type="repository",
        target_id=repo["id"],
        diff={"host": verified["host"]},
    )
    return {"repo_id": repo["id"], "status": "verified", "host": verified["host"]}
