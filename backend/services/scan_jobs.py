"""What a worker does with one claimed scan, as the tenant that asked for it."""

from __future__ import annotations

import logging
import time
from typing import Any

from api import deps
from auth.models import UserRole
from auth.principal import DEFAULT_TENANT, Principal, reset_current_principal, set_current_principal
from db_client.tenant_scope import TenantDatabase
from services import scan_queue
from services.dismissal_clearing import clear_after_scan
from services.finding_store import delete_scan_findings
from services.git_tokens import clone_token
from services.live_jobs import LIVE, run_live_job
from services.scan_events import announce
from services.scan_pipeline import checkpoints, clone_repository, persist, process_scan_with_timeout, salvage
from services.scan_pipeline.repo_clone import CloneError, get_secure_clone_dir, head_commit
from services.scan_state import TERMINAL_STATES, ScanState
from services.stored_secrets import UnreadableSecretError
from utils.scanner_lifecycle import scanner_scope

logger = logging.getLogger(__name__)

REPOSITORY, PULL_REQUEST = "repository", "pull_request"


def system_principal(tenant_id: str | None) -> Principal:
    """The server acting for one tenant, when no caller is present."""
    return Principal(
        token_id="scan-worker",  # noqa: S106 - a name for the logs
        kind="service",
        tenant_id=tenant_id or DEFAULT_TENANT,
        role=UserRole.SECURITY_LEAD,
    )


async def _scan_repository(db: Any, scan: dict[str, Any], repo: dict[str, Any], token: str | None) -> None:
    job = scan["job"]
    branch = job.get("branch") or repo.get("branch")
    path = await clone_repository(repo["url"], token, branch, scan_queue.checkout_name(scan))
    await scan_queue.write(db, scan["id"], {"commit_sha": await head_commit(path), "branch": branch})
    await process_scan_with_timeout(
        db,
        repo["id"],
        scan["id"],
        path,
        tier=job.get("tier"),
        required_scanners=tuple(job.get("required") or ()),
        timeout_override=job.get("timeout_s"),
        categories=tuple(job.get("categories") or ()),
    )
    await clear_after_scan(db, scan["id"])


async def _forget_earlier_attempt(db: Any, scan: dict[str, Any]) -> None:
    await delete_scan_findings(db, scan["id"])
    for attempt in range(1, scan["job"].get("attempts", 1)):  # its worker died before cleaning up
        earlier = {**scan, "job": {**scan["job"], "attempts": attempt}}
        if path := get_secure_clone_dir(scan_queue.checkout_name(earlier)):
            persist.cleanup(path)


async def run_job(raw_db: Any, scan: dict[str, Any]) -> None:
    """Run ``scan`` to an end state. Only cancellation leaves it unfinished."""
    principal = system_principal(scan.get("tenant_id"))
    set_current_principal(principal)  # settings and provider keys follow it
    scan_queue.hold(scan)
    db = TenantDatabase(raw_db, principal)
    kind = scan["job"]["kind"]
    try:
        async with scanner_scope(scan["id"]):
            await _run(db, scan, kind)
        if kind != LIVE:  # a live scan sends its own webhook when it ends
            await announce(db, scan["id"])
    except scan_queue.ScanTakenAway:
        logger.info("Scan %s was cancelled or taken over; its result is dropped", scan["id"])


async def _run(db: Any, scan: dict[str, Any], kind: str) -> None:
    is_pull_request = kind == PULL_REQUEST
    try:
        repo = await db.repositories.find_one({"id": scan["repo_id"]}, {"_id": 0})
        if not repo:
            raise CloneError("The repository was removed")
        await _forget_earlier_attempt(db, scan)
        if kind == LIVE:  # no checkout, so no git token
            return await run_live_job(db, scan, repo)
        token = await clone_token(deps.get_git_integration(), repo)
        if is_pull_request:
            from services.pull_requests.scan import scan_pull_request

            await scan_pull_request(db, scan, repo, token)
        else:
            await _scan_repository(db, scan, repo, token)
    except scan_queue.ScanTakenAway:
        raise
    except (CloneError, UnreadableSecretError) as exc:
        await _fail(db, scan, str(exc), kind)
    except Exception:
        logger.exception("Scan %s failed", scan["id"])
        await _fail(db, scan, "The scan failed because of an internal error", kind)


async def _fail(db: Any, scan: dict[str, Any], message: str, kind: str) -> None:
    # Only a repository scan says something about the repository's own status.
    repo_id = scan["repo_id"] if kind == REPOSITORY else None
    if not await salvage.finish(db, repo_id, scan["id"], ScanState.FAILED, message):
        await persist.mark_ended(db, repo_id, scan["id"], ScanState.FAILED.value, message)


async def report_given_up(raw_db: Any, scan: dict[str, Any]) -> None:
    """Tell webhooks and the pull request that no result will come."""
    principal = system_principal(scan.get("tenant_id"))
    previous = set_current_principal(principal)
    db = TenantDatabase(raw_db, principal)
    try:
        if scan["job"]["kind"] != LIVE:  # keep what the lost workers' scanners stored
            repo_id = scan["repo_id"] if scan["job"]["kind"] == REPOSITORY else None
            await salvage.finish(db, repo_id, scan["id"], ScanState.FAILED, "The scan was interrupted")
        await announce(db, scan["id"])
        if scan["job"]["kind"] == PULL_REQUEST:
            from services.pull_requests.publish import publish_ended

            await publish_ended(db, deps.get_git_integration(), scan)
    except Exception:  # the worker must go on
        logger.exception("Could not report the end of scan %s", scan["id"])
    finally:
        reset_current_principal(previous)


async def finish_orphans(raw_db: Any) -> None:
    """Scans that ended while nobody was running them, such as a cancel after the worker died."""
    for plan in await raw_db[checkpoints.COLLECTION].find({"kind": "plan"}).to_list(1000):
        same = {"id": plan["scan_id"], "tenant_id": plan.get("tenant_id")}
        scan = await raw_db.scans.find_one(same, {"_id": 0})
        held = ((scan or {}).get("lease") or {}).get("until", 0) > time.time()
        if scan and (held or scan.get("status") not in TERMINAL_STATES):
            continue
        principal = system_principal(plan.get("tenant_id"))
        previous = set_current_principal(principal)
        db = TenantDatabase(raw_db, principal)
        try:
            if not scan or scan.get("scanner_runs") is not None:
                await checkpoints.delete(db, plan["scan_id"])
                continue
            repo_id = scan["repo_id"] if (scan.get("job") or {}).get("kind") == REPOSITORY else None
            state = ScanState(scan["status"])
            await salvage.finish(db, repo_id, scan["id"], state, "The scan did not finish")
        finally:
            reset_current_principal(previous)
