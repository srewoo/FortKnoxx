"""Starting live scans (DAST, API, recon) against a repository's registered target."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from api import deps
from api.schemas.live_scans import ApiScanRequest, GuardedDastScanRequest, ReconScanRequest
from engines.api_testing.injection_common import CLASSES as INJECTION_CLASSES
from engines.feature_tiers import experimental_enabled
from services import engagement, live_jobs
from services.dast_orchestrator import run_dast_scan
from services.live_authorization import (
    LiveScanRefused,
    api_description,
    authorise,
    checked_login,
    registered_target,
    require_production_approval,
)
from services.live_identities import LiveIdentityError, log_in
from services.production_targets import targets_production
from services.recon_guard import validate_nuclei_templates
from services.target_guard import TargetGuardError

router = APIRouter(tags=["scans"])

_DAST_FLAGS = ("enable_zap", "enable_nuclei", "enable_schemathesis", "enable_dom_xss", "enable_nosql",
               "enable_jwt_tampering", "enable_write_access", "enable_access_suite", "enable_browser_crawl", "enable_client_xss")  # fmt: skip


@contextmanager
def _as_http() -> Iterator[None]:
    try:
        yield
    except LiveScanRefused as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    except TargetGuardError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


async def enforce_production_approval(
    db: Any,
    repo: dict[str, Any],
    *,
    claimed_environment: str | None,
    authorization_id: str | None,
    action: str,
) -> None:
    """Production needs a stored approval, whatever environment the client claims.

    The repository's registered ``target_environment`` wins over the request
    body, so a caller cannot label a production target "staging" to skip it.
    """
    if claimed_environment != "production" and not await targets_production(db, repo):
        return
    with _as_http():
        await require_production_approval(db, repo, authorization_id=authorization_id, action=action)


def _scan_doc(
    repo_id: str, scan_type: str, url: str, authorization_id: str | None, **fields: Any
) -> dict[str, Any]:
    return {"id": str(uuid.uuid4()), "repo_id": repo_id, "status": "queued", "scan_type": scan_type,
            "target_url": url, "authorization_id": authorization_id,
            "started_at": datetime.now(UTC).isoformat(), **fields}  # fmt: skip


def _queued(doc: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"scan_id": doc["id"], "repo_id": doc["repo_id"], "status": "queued",
            "target_url": doc["target_url"], **extra}  # fmt: skip


def _check_browser(payload: GuardedDastScanRequest) -> None:
    """Asking for something switched off is refused, not quietly left out."""
    for flag, feature in (("enable_browser_crawl", "browser_crawl"), ("enable_client_xss", "client_xss")):
        if getattr(payload, flag) and not experimental_enabled(feature):
            raise HTTPException(status_code=422, detail=f"{feature} is off (FORTKNOXX_EXPERIMENTAL).")
    if payload.enable_client_xss and not payload.enable_browser_crawl:
        raise HTTPException(status_code=422, detail="The script proof needs the browser crawl.")


def _dast_options(payload: GuardedDastScanRequest, repo: dict[str, Any], url: str) -> dict[str, Any]:
    return {
        "scan_type": "dast", "profile": payload.profile, "max_crawl_pages": payload.max_crawl_pages,
        "probe_paths": payload.probe_paths, "templates": payload.nuclei_templates,
        "openapi_url": api_description(repo, url, None), "allow_private": bool(repo.get("allow_private_dast")),
        **{flag: getattr(payload, flag) for flag in _DAST_FLAGS},
        "injection_classes": _injection(payload),
    }  # fmt: skip


def _injection(payload: GuardedDastScanRequest) -> list[str] | None:
    """The injection proofs asked for (ADR-026); None when the scan did not ask for any."""
    if not payload.enable_injection_proofs:
        return None
    return sorted(set(payload.injection_classes or INJECTION_CLASSES))


def _inline_users(repo: dict[str, Any], url: str, **configs: dict[str, Any] | None) -> dict[str, Any]:
    return {part: checked_login(repo, url, config) for part, config in configs.items()}


async def _dast_users(
    db: Any, repo: dict[str, Any], url: str, payload: GuardedDastScanRequest, inline: dict[str, Any]
) -> dict[str, Any]:
    """The identities to scan with: those the request carried, or the saved ones."""
    users = dict(inline)
    if payload.use_saved_identities:
        try:
            users |= await log_in(db, repo, url, later=live_jobs.queueable(inline))
        except LiveIdentityError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    return users


@router.post("/scans/{repo_id}/dast")
async def start_guarded_dast_scan(
    repo_id: str,
    payload: GuardedDastScanRequest,
    background_tasks: BackgroundTasks,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    with _as_http():
        repo, url = await registered_target(db, repo_id, payload.target_url)
        if payload.enable_nuclei:
            validate_nuclei_templates(payload.nuclei_templates)
        _check_browser(payload)
        options = _dast_options(payload, repo, url)
        inline = _inline_users(repo, url, primary=payload.auth_config, secondary=payload.secondary_auth_config,
                               admin=payload.admin_auth_config)  # fmt: skip
        # Before the test users log in: a refused scan sends nothing.
        options["production_steps"] = await authorise(db, repo, url, options, payload.authorization_id)
    users = await _dast_users(db, repo, url, payload, inline)
    doc = _scan_doc(repo["id"], "dast", url, payload.authorization_id, profile=payload.profile,
                    changed_files=payload.changed_files, commit_sha=payload.commit_sha)  # fmt: skip
    await engagement.record_live(db, doc, "live", repo, url, payload.authorization_id, options=options,
                                 users=users, saved_identities=payload.use_saved_identities)  # fmt: skip
    # No login details in the request: the scan goes on the queue and survives a restart.
    await live_jobs.start(db, background_tasks, doc, options, users,
                          use_saved_identities=payload.use_saved_identities, inline_users=inline)  # fmt: skip
    return _queued(doc, profile=payload.profile)


@router.post("/scans/{repo_id}/api-scan")
async def start_api_scan(
    repo_id: str,
    payload: ApiScanRequest,
    background_tasks: BackgroundTasks,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    with _as_http():
        repo, url = await registered_target(db, repo_id, payload.target_url)
        spec = api_description(repo, url, payload.openapi_url)
        options = {"enable_schemathesis": payload.enable_schemathesis}
        users = _inline_users(repo, url, primary=payload.auth_config, secondary=payload.secondary_auth_config)
        steps = await authorise(db, repo, url, options, payload.authorization_id)
    doc = _scan_doc(repo["id"], "api_schemathesis", url, payload.authorization_id, openapi_url=spec)
    await engagement.record_live(db, doc, "live", repo, url, payload.authorization_id,
                                 options={"scan_type": "api_schemathesis", **options}, users=users)  # fmt: skip
    await db.scans.insert_one(dict(doc))
    background_tasks.add_task(
        run_dast_scan, db, scan_id=doc["id"], repo_id=repo["id"], target_url=url, scan_type="api_schemathesis",
        openapi_url=spec, auth_config=users["primary"], secondary_auth_config=users["secondary"],
        enable_schemathesis=payload.enable_schemathesis, allow_private=bool(repo.get("allow_private_dast")),
        production_steps=steps,
    )  # fmt: skip
    return _queued(doc, scan_type="api_schemathesis")


@router.post("/scans/{repo_id}/recon")
async def start_recon_scan(
    repo_id: str,
    payload: ReconScanRequest,
    background_tasks: BackgroundTasks,
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    with _as_http():
        repo, url = await registered_target(db, repo_id, payload.target_url)
        templates = validate_nuclei_templates(payload.templates)
        steps = await authorise(db, repo, url, {"scan_type": "recon_nuclei"}, payload.authorization_id)
    doc = _scan_doc(repo["id"], "recon_nuclei", url, payload.authorization_id, templates=templates)
    await engagement.record_live(db, doc, "live", repo, url, payload.authorization_id,
                                 options={"scan_type": "recon_nuclei"})  # fmt: skip
    await db.scans.insert_one(dict(doc))
    background_tasks.add_task(
        run_dast_scan, db, scan_id=doc["id"], repo_id=repo["id"], target_url=url, scan_type="recon_nuclei",
        templates=templates, allow_private=bool(repo.get("allow_private_dast")), production_steps=steps,
    )  # fmt: skip
    return _queued(doc, scan_type="recon_nuclei", templates=templates)
