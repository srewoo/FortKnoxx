"""A person judged a finding of a pull request: update its numbers and its check."""

from __future__ import annotations

import logging
from typing import Any

from services.git_tokens import clone_token
from services.scan_pipeline.persist import count_severities
from services.scan_verdict import findings_of
from services.stored_secrets import UnreadableSecretError

from .publish import publish_result
from .select import NEW

logger = logging.getLogger(__name__)


async def after_decision(db: Any, git: Any, scan_id: str) -> None:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        return
    confirmed = await findings_of(db, scan)
    new = [f for f in confirmed if f.get("pull_request_role") == NEW]
    counts = {f"{level}_count": n for level, n in count_severities(new).items()}
    await db.scans.update_one({"id": scan_id}, {"$set": {"vulnerabilities_count": len(new), **counts}})
    repo = await db.repositories.find_one({"id": scan["repo_id"]}, {"_id": 0})
    try:
        token = await clone_token(git, repo) if repo else None
    except UnreadableSecretError as exc:
        logger.warning("Could not update the pull request of scan %s: %s", scan_id, exc)
        return
    if repo:
        await publish_result(db, scan_id, repo, token)
