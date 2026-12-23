"""Where findings live: those of repositories, and those of pull requests."""

from __future__ import annotations

from typing import Any

FINDINGS, PULL_REQUEST_FINDINGS = "vulnerabilities", "pull_request_findings"
COLLECTIONS = (FINDINGS, PULL_REQUEST_FINDINGS)


async def locate(
    db: Any, query: dict[str, Any], projection: dict[str, int] | None = None
) -> tuple[str, dict] | None:
    """The collection and document of one finding, or None."""
    for name in COLLECTIONS:
        if finding := await db[name].find_one(query, projection or {"_id": 0}):
            return name, finding
    return None
