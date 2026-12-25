"""Live scans on the scan queue (ADR-017, amended 2026-12-23).

WHY: a live scan started as a background task of the API process was lost on a
restart. The queue was kept away from live scans because their requests carry
the target's login details, which must not be stored. A scan that logs in the
repository's saved test users, or needs no login, has nothing secret in its
request: its options are plain, and the worker logs the saved users in again.
Those scans are queued. A scan given login details in the request still runs in
the API process, as before.
"""

from __future__ import annotations

import logging
from typing import Any

from services import scan_queue
from services.dast_orchestrator import run_dast_scan
from services.live_authorization import LiveScanRefused, api_description, authorise, registered_target
from services.live_identities import LiveIdentityError, log_in
from services.live_policy import refuse

logger = logging.getLogger(__name__)

LIVE = "live"
_SECRET_OPTIONS = ("auth_config", "secondary_auth_config", "admin_auth_config")


def queueable(inline_users: dict[str, Any] | None) -> bool:
    """True when the request itself carries no login details (saved test users, or none at all)."""
    return not any((inline_users or {}).values())


async def start(
    db: Any, background_tasks: Any, scan_doc: dict[str, Any], options: dict[str, Any], users: dict[str, Any], *,
    use_saved_identities: bool, inline_users: dict[str, Any] | None = None,
) -> None:  # fmt: skip
    """Store the scan and get it running: on the queue when it holds no secret, else in this process.

    ``users`` are the identities to scan with now; ``inline_users`` those that came in the request.
    """
    leaked = [name for name in _SECRET_OPTIONS if name in options]
    if leaked:
        raise ValueError(f"login details must not be passed as scan options: {', '.join(leaked)}")
    if queueable(inline_users):
        job = scan_queue.new_job(LIVE, options=options, saved_identities=use_saved_identities)
        await db.scans.insert_one({**scan_doc, "job": job})
        return
    await db.scans.insert_one(scan_doc)
    background_tasks.add_task(
        run_dast_scan, db, scan_id=scan_doc["id"], repo_id=scan_doc["repo_id"], target_url=scan_doc["target_url"],
        auth_config=users.get("primary"), secondary_auth_config=users.get("secondary"),
        admin_auth_config=users.get("admin"), **options,
    )  # fmt: skip


async def run_live_job(db: Any, scan: dict[str, Any], repo: dict[str, Any]) -> None:
    """A worker's side of a queued live scan. Every ending, a refusal included, sends the webhook."""
    job = scan["job"]
    options = dict(job.get("options") or {})
    try:
        # The target, its environment, the proof or the approval may have changed since the scan was queued.
        repo, target = await registered_target(db, repo["id"], scan.get("target_url"))
        options["allow_private"] = bool(repo.get("allow_private_dast"))
        options["openapi_url"] = api_description(repo, target, None)
        options["production_steps"] = await authorise(db, repo, target, options, scan.get("authorization_id"))
        users = await log_in(db, repo, target) if job.get("saved_identities") else {}
    except (LiveScanRefused, LiveIdentityError) as exc:
        await refuse(db, scan["id"], repo["id"], str(exc))
        return
    await run_dast_scan(
        db, scan_id=scan["id"], repo_id=repo["id"], target_url=target,
        auth_config=users.get("primary"), secondary_auth_config=users.get("secondary"),
        admin_auth_config=users.get("admin"), **options,
    )  # fmt: skip
