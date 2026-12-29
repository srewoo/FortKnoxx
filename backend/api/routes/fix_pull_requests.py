"""Open a pull request with a proposed patch: only on a person's click, and every attempt audited.

The finding and repository checks (tenant, assigned repositories, permission)
are made by ``auth.authorize`` from ``auth.route_policy``.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from engines.feature_tiers import experimental_enabled
from services.audit_writer import record_audit
from services.finding_store import locate
from services.fix_pr import proposals, publish
from services.git_tokens import clone_token
from services.stored_secrets import UnreadableSecretError

router = APIRouter(tags=["fix pull requests"])

FIELD = "fix_pull_requests"
# Token kinds a person signs in with. Anything else (agents, services, runners, and a
# server with sign-in switched off) is refused, including kinds added later.
_PEOPLE = frozenset({"api_token", "env_token", "user"})


class OpenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    patch_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class SwitchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


def _public(record: dict) -> dict[str, Any]:
    return {key: record.get(key) for key in ("url", "number", "draft", "branch")}


async def _audit(action: str, target_id: str, diff: dict, target_type: str = "finding") -> bool:
    return await record_audit(action=action, target_type=target_type, target_id=target_id, diff=diff)


async def _finding_and_repo(db: Any, finding_id: str) -> tuple[dict, dict]:
    located = await locate(db, {"id": finding_id})
    repo = located and await db.repositories.find_one({"id": located[1].get("repo_id")}, {"_id": 0})
    if not located or not repo:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return located[1], repo


def _switched_off(repo: dict) -> str | None:
    if not experimental_enabled(FIELD):
        return "Pull requests with fixes are not switched on for this installation"
    if not (repo.get(FIELD) or {}).get("enabled"):
        return "Pull requests with fixes are not switched on for this repository"
    return None


@router.get("/repositories/{repo_id}/fix-pull-requests")
async def read_switch(repo_id: str, db=Depends(deps.get_db)) -> dict[str, bool]:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0}) or {}
    return {"installed": experimental_enabled(FIELD), "enabled": bool((repo.get(FIELD) or {}).get("enabled"))}


@router.put("/repositories/{repo_id}/fix-pull-requests")
async def set_switch(repo_id: str, payload: SwitchRequest, db=Depends(deps.get_db)) -> dict[str, bool]:
    if not await _audit("fix_pr.switched", repo_id, {"enabled": payload.enabled}, "repository"):
        raise HTTPException(status_code=503, detail="The audit log cannot be written; nothing was changed")
    await db.repositories.update_one({"id": repo_id}, {"$set": {FIELD: {"enabled": payload.enabled}}})
    return {"installed": experimental_enabled(FIELD), "enabled": payload.enabled}


@router.get("/findings/{finding_id}/pull-request")
async def read_pull_request(finding_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    _, repo = await _finding_and_repo(db, finding_id)
    rows = await db.fix_pull_requests.find({"finding_id": finding_id}, {"_id": 0}).to_list(20)
    opened = next((r for r in reversed(rows) if r.get("state") == "opened"), None)
    why = _switched_off(repo)
    return {"available": why is None, "reason": why, "pull_request": opened and _public(opened)}


async def _attempt(db: Any, git: Any, principal: Any, finding: dict, repo: dict, wanted: str) -> dict:
    """Everything that can refuse, then the publication. Raises PublishError."""
    if principal.kind not in _PEOPLE:
        raise publish.PublishError("Only a person who is signed in can open a pull request", status=403)
    if why := _switched_off(repo):
        raise publish.PublishError(why)
    proposal = await proposals.find(db, finding["id"], wanted)
    if proposal is None:
        raise publish.PublishError("No verified patch with this hash was shown for this finding")
    try:
        token = await clone_token(git, repo)
    except UnreadableSecretError as exc:
        raise publish.PublishError(f"{exc}. Remove the repository and add it again") from exc
    if not await _audit("fix_pr.requested", finding["id"], {"repo_id": repo["id"], "patch_hash": wanted}):
        raise publish.PublishError("The audit log cannot be written; nothing was done", status=503)
    return await publish.open_pull_request(db, finding=finding, repo=repo, proposal=proposal, token=token)


@router.post("/findings/{finding_id}/pull-request")
async def open_pull_request(
    finding_id: str,
    payload: OpenRequest,
    request: Request,
    db=Depends(deps.get_db),
    git=Depends(deps.get_git_integration),
) -> dict[str, Any]:
    finding, repo = await _finding_and_repo(db, finding_id)
    diff: dict[str, Any] = {"repo_id": repo["id"], "patch_hash": payload.patch_hash}
    try:
        made = await _attempt(db, git, request.state.principal, finding, repo, payload.patch_hash)
    except publish.PublishError as exc:
        action = "fix_pr.failed" if exc.status == 502 else "fix_pr.refused"
        await _audit(action, finding_id, diff | {"reason": str(exc)})
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    except Exception as exc:
        # Something may already be on the host, so the trail must not end at "requested".
        await _audit("fix_pr.failed", finding_id, diff | {"reason": type(exc).__name__})
        raise
    seen = {"branch": made["branch"], "url": made["url"]}
    await _audit("fix_pr.opened", finding_id, diff | seen)
    return _public(made)
