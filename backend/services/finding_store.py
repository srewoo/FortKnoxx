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


# Everything a scan wrote about its findings.
_OF_A_SCAN = (*COLLECTIONS, "hidden_findings", "quality_issues", "compliance_issues", "pentest_requests")


async def delete_scan_findings(db: Any, scan_id: str) -> None:
    for name in _OF_A_SCAN:
        await db[name].delete_many({"scan_id": scan_id})
    # Drafts of a test report go with the scan; a signed report is kept (ADR-028).
    await db["test_reports"].delete_many({"scan_id": scan_id, "status": {"$in": ["draft", "superseded"]}})
