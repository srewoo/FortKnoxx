"""Scans asked for through the API, not by the Git host's webhook.

The caller chooses the branches and the profile, so such a scan may not stand in
for the webhook's: its result reaches the pull request only if it compared the
right commits and does not overrule a check that has not passed.
"""

from __future__ import annotations

import logging
from typing import Any

from services.scan_pipeline.repo_clone import CloneError, clone_base_dir, refspec, run_git
from services.scan_verdict import verdict

from .hosts import Host

logger = logging.getLogger(__name__)

API, WEBHOOK = "api", "webhook"


def is_manual(scan: dict[str, Any]) -> bool:
    return (scan.get("pull_request") or {}).get("source") == API


async def _commit_of(url: str, token: str | None, ref: str) -> str | None:
    """The commit a branch, tag or id stands for; None if the server has no such name."""
    full = refspec(ref)
    if full == ref and len(ref) == 40:
        return ref
    peeled = f"{full}^{{}}"  # what an annotated tag points at
    listed = ["ls-remote", "--", url, full, peeled]
    rows = await run_git(listed, cwd=clone_base_dir(), url=url, token=token, ref=ref)
    found = {name: commit for commit, name in (row.split("\t") for row in rows.splitlines())}
    return found.get(peeled) or found.get(full)


async def is_same_commit(url: str, token: str | None, base: str, head: str) -> bool:
    """False too if the server can't say: the scan then fails or finds no changes by itself."""
    if refspec(base) == refspec(head):
        return True
    try:
        base_commit = await _commit_of(url, token, base)
        return base_commit is not None and base_commit == await _commit_of(url, token, head)
    except CloneError as exc:
        logger.info("Could not compare base and head before queuing: %s", exc)
        return False


async def _unpassed_webhook_check(db: Any, scan: dict[str, Any]) -> bool:
    """Is there a webhook scan of this commit that has not passed (the newest per pull request)?"""
    query = {
        "repo_id": scan["repo_id"],
        "scan_type": "pull_request",
        "pull_request.head_sha": scan["pull_request"]["head_sha"],
        "pull_request.source": {"$ne": API},
    }
    newest: dict[Any, dict[str, Any]] = {}
    for other in await db.scans.find(query, {"_id": 0}).sort("started_at", -1).to_list(1000):
        newest.setdefault(other["pull_request"].get("number"), other)
    for other in newest.values():
        if not (await verdict(db, other))["passed"]:
            return True
    return False


async def refusal(db: Any, host: Host, scan: dict[str, Any], gate: dict[str, Any]) -> str | None:
    """Why this result must not be published, or None."""
    pull = scan["pull_request"]
    actual = await host.pull_request()
    base = str(pull.get("base_ref")).removeprefix("refs/heads/")
    if base != actual.base:
        return f"the pull request merges into '{actual.base}', but the changes were compared with '{base}'"
    if pull.get("head_sha") != actual.head_sha:
        return "the scanned commit is not the newest commit of the pull request"
    if not gate["passed"]:
        return None
    if not (await verdict(db, {**scan, "profile": None}))["passed"]:
        return f"the profile '{scan.get('profile')}' passes findings that the pull request check fails"
    if await _unpassed_webhook_check(db, scan):
        return "the webhook check of this commit has not passed"
    return None
