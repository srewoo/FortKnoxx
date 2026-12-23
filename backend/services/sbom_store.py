"""The complete package list (CycloneDX) of a repository's last scan."""

from __future__ import annotations

import gzip
import logging
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)

_MAX_BYTES = 15_000_000  # MongoDB refuses documents above 16 MB


async def save(db: Any, repo_id: str, scan_id: str, document: bytes | None) -> None:
    """Replaces the earlier list. A scan without Syft changes nothing; ``scan_id`` tells how old a list is."""
    if not document:
        return
    packed = gzip.compress(document)
    if len(packed) > _MAX_BYTES:
        logger.warning("The package list of %s is too large to keep (%d bytes)", repo_id, len(packed))
        return
    saved = {"scan_id": scan_id, "created_at": datetime.now(UTC).isoformat(), "cyclonedx": packed}
    await db.sboms.update_one({"repo_id": repo_id}, {"$set": saved}, upsert=True)


async def load(db: Any, repo_id: str) -> bytes | None:
    saved = await db.sboms.find_one({"repo_id": repo_id}, {"_id": 0})
    return gzip.decompress(saved["cyclonedx"]) if saved else None
