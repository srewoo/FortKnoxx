"""Webhooks from GitHub and GitLab, and the per-repository setting that creates them."""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict

from api import deps
from auth.principal import reset_current_principal, set_current_principal
from db_client.tenant_scope import TenantDatabase
from services.audit_writer import record_audit
from services.pull_requests import settings as checks
from services.pull_requests.enqueue import enqueue_pull_request
from services.pull_requests.events import PullRequestEvent, is_genuine, read_event
from services.pull_requests.manual import WEBHOOK
from services.scan_jobs import system_principal
from services.scan_pipeline.repo_clone import CloneError
from services.stored_secrets import CredentialStoreUnavailable, UnreadableSecretError

router = APIRouter(tags=["pull requests"])
public_router = APIRouter(tags=["pull requests"])
logger = logging.getLogger(__name__)

_MAX_BODY = 5 * 1024 * 1024


class ChecksRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_on_push: bool = False


async def _repo(db: Any, repo_id: str) -> dict[str, Any]:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    return repo


@router.get("/repositories/{repo_id}/pull-request-checks")
async def get_checks(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    return checks.public_view(await _repo(db, repo_id))


@router.post("/repositories/{repo_id}/pull-request-checks", status_code=status.HTTP_201_CREATED)
async def enable_checks(repo_id: str, payload: ChecksRequest, db=Depends(deps.get_db)) -> dict[str, Any]:
    """Create the webhook address and secret. The secret is shown once; calling again replaces both."""
    await _repo(db, repo_id)
    try:
        created = await checks.enable(db, repo_id, scan_on_push=payload.scan_on_push)
    except CredentialStoreUnavailable as exc:
        raise HTTPException(503, "Set ENCRYPTION_MASTER_KEY on the server and restart it") from exc
    await record_audit(action="pull_request_checks.enabled", target_type="repository", target_id=repo_id)
    return created


@router.delete("/repositories/{repo_id}/pull-request-checks", status_code=status.HTTP_204_NO_CONTENT)
async def disable_checks(repo_id: str, db=Depends(deps.get_db)) -> Response:
    await _repo(db, repo_id)
    await checks.disable(db, repo_id)
    await record_audit(action="pull_request_checks.disabled", target_type="repository", target_id=repo_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def _body(request: Request) -> bytes:
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > _MAX_BODY:
            raise HTTPException(413, "Webhook payload is too large")
    return body


async def _start(db: Any, repo: dict[str, Any], event: Any) -> dict[str, Any]:
    if isinstance(event, PullRequestEvent):
        scan_id, is_new = await enqueue_pull_request(
            db,
            repo,
            base_ref=event.base_ref,
            head_ref=event.head_ref,
            head_sha=event.head_sha,
            number=event.number,
            source=WEBHOOK,
        )
        return {"scan_id": scan_id, "result": "queued" if is_new else "already scanned"}
    if not repo[checks.FIELD].get("scan_on_push") or event.branch != repo.get("branch"):
        return {"result": "ignored"}
    # A waiting scan will read the newest code anyway.
    waiting = {"repo_id": repo["id"], "status": "queued", "job.kind": "repository"}
    if queued := await db.scans.find_one(waiting, {"_id": 0, "id": 1}):
        return {"scan_id": queued["id"], "result": "already queued"}
    from api.routes.scan_start import start_scan

    queued = await start_scan(repo["id"], db=db, git=deps.get_git_integration())
    return {"scan_id": queued["scan_id"], "result": "queued"}


@public_router.post("/hooks/git/{hook_id}", status_code=status.HTTP_202_ACCEPTED)
async def receive(hook_id: str, request: Request) -> dict[str, Any]:
    """Authenticated by the webhook secret instead of an API token."""
    body = await _body(request)
    raw_db = deps.get_system_db()
    try:
        found = await checks.repo_for_hook(raw_db, hook_id)
    except UnreadableSecretError as exc:
        logger.error("Webhook %s…: %s", hook_id[:6], exc)
        raise HTTPException(503, "The webhook secret can't be read") from exc
    if not found or not is_genuine(request.headers, body, found[1]):
        # Same answer for both, so nobody can find out which addresses exist.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown address or wrong secret")
    repo = found[0]
    try:
        event = read_event(request.headers, json.loads(body))
    except ValueError as exc:
        raise HTTPException(
            400, "The payload can't be read. Choose the content type application/json"
        ) from exc
    if event is None:
        return {"result": "ignored"}
    if repo["id"].rpartition("_")[2] != event.project_id:
        raise HTTPException(400, "This address belongs to another repository")
    principal = system_principal(repo.get("tenant_id"))
    previous = set_current_principal(principal)
    try:
        return await _start(TenantDatabase(raw_db, principal), repo, event)
    except CloneError as exc:
        raise HTTPException(400, str(exc)) from exc
    finally:
        reset_current_principal(previous)
