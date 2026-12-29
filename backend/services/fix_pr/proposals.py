"""The patches that were shown to someone, kept so that a pull request holds exactly one of them.

The browser sends back only a hash. The diff it stands for is the server's own
copy, so nobody can have other content committed under a verified patch's name.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime
from typing import Any

from services.scan_pipeline.repo_clone import CloneError, head_commit

logger = logging.getLogger(__name__)


def patch_hash(diff: str) -> str:
    return hashlib.sha256(diff.encode()).hexdigest()


async def remember(db: Any, finding: dict[str, Any], result: Any, checkout: str) -> dict[str, str] | None:
    """Keep a verified patch with the commit it was checked on; None for any other."""
    if result.verification.get("status") != "verified":
        return None
    try:
        commit = await head_commit(checkout)
    except CloneError:
        logger.warning("The commit of the checkout is unknown; this patch cannot become a pull request")
        return None
    key = {"finding_id": finding["id"], "patch_hash": patch_hash(result.diff)}
    kept = {
        "repo_id": finding["repo_id"],
        "diff": result.diff,
        "base_commit": commit,
        "provider": result.provider,
        "verification": result.verification,
        "created_at": datetime.now(UTC).isoformat(),
    }
    await db.fix_proposals.update_one(key, {"$set": kept}, upsert=True)
    return {"patch_hash": key["patch_hash"], "base_commit": commit}


async def find(db: Any, finding_id: str, wanted: str) -> dict[str, Any] | None:
    return await db.fix_proposals.find_one({"finding_id": finding_id, "patch_hash": wanted}, {"_id": 0})
