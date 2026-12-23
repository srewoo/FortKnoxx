"""What a worker does with one claimed scan, as the tenant that asked for it."""

from __future__ import annotations

import logging
from typing import Any

from api import deps
from auth.models import UserRole
from auth.principal import DEFAULT_TENANT, Principal, reset_current_principal, set_current_principal
from db_client.tenant_scope import TenantDatabase
from services import scan_queue
from services.git_tokens import clone_token
from services.scan_events import announce
from services.scan_pipeline import clone_repository, persist, process_scan_with_timeout
from services.scan_pipeline.repo_clone import CloneError, get_secure_clone_dir, head_commit
from services.scan_state import ScanState
from services.stored_secrets import UnreadableSecretError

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
    path = await clone_repository(
        repo["url"], token, job.get("branch") or repo.get("branch"), scan_queue.checkout_name(scan)
    )
    await scan_queue.write(db, scan["id"], {"commit_sha": await head_commit(path)})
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


async def _forget_earlier_attempt(db: Any, scan: dict[str, Any]) -> None:
    for collection in (db.vulnerabilities, db.quality_issues, db.compliance_issues, db.pull_request_findings):
        await collection.delete_many({"scan_id": scan["id"]})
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
    is_pull_request = scan["job"]["kind"] == PULL_REQUEST
    try:
        await _run(db, scan, is_pull_request)
        await announce(db, scan["id"])
    except scan_queue.ScanTakenAway:
        logger.info("Scan %s was cancelled or taken over; its result is dropped", scan["id"])


async def _run(db: Any, scan: dict[str, Any], is_pull_request: bool) -> None:
    try:
        repo = await db.repositories.find_one({"id": scan["repo_id"]}, {"_id": 0})
        if not repo:
            raise CloneError("The repository was removed")
        await _forget_earlier_attempt(db, scan)
        token = await clone_token(deps.get_git_integration(), repo)
        if is_pull_request:
            from services.pull_requests.scan import scan_pull_request

            await scan_pull_request(db, scan, repo, token)
        else:
            await _scan_repository(db, scan, repo, token)
    except scan_queue.ScanTakenAway:
        raise
    except (CloneError, UnreadableSecretError) as exc:
        await _fail(db, scan, str(exc), is_pull_request)
    except Exception:
        logger.exception("Scan %s failed", scan["id"])
        await _fail(db, scan, "The scan failed because of an internal error", is_pull_request)


async def _fail(db: Any, scan: dict[str, Any], message: str, is_pull_request: bool) -> None:
    repo_id = None if is_pull_request else scan["repo_id"]
    await persist.mark_ended(db, repo_id, scan["id"], ScanState.FAILED.value, message)


async def report_given_up(raw_db: Any, scan: dict[str, Any]) -> None:
    """Tell webhooks and the pull request that no result will come."""
    principal = system_principal(scan.get("tenant_id"))
    previous = set_current_principal(principal)
    db = TenantDatabase(raw_db, principal)
    try:
        await announce(db, scan["id"])
        if scan["job"]["kind"] == PULL_REQUEST:
            from services.pull_requests.publish import publish_ended

            await publish_ended(db, deps.get_git_integration(), scan)
    except Exception:  # the worker must go on
        logger.exception("Could not report the end of scan %s", scan["id"])
    finally:
        reset_current_principal(previous)
