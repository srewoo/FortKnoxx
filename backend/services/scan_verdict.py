"""Everything a report, the release gate and a pull request comment read about one scan."""

from __future__ import annotations

from typing import Any

from engines.triage.evidence_gate import CONFIRMED_QUERY
from services.access_matrix import access_changes
from services.release_gate import evaluate_gate
from services.scan_profiles import UnknownProfileError, get_profile

_CAP = 20_000


def is_pull_request(scan: dict[str, Any]) -> bool:
    return scan.get("scan_type") == "pull_request"


async def findings_of(
    db: Any, scan: dict[str, Any], query: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """The scan's findings; by default those that need no further review."""
    collection = db.pull_request_findings if is_pull_request(scan) else db.vulnerabilities
    wanted = {"scan_id": scan["id"], **(CONFIRMED_QUERY if query is None else query)}
    return await collection.find(wanted, {"_id": 0}).to_list(_CAP)


async def findings_by_scan_id(db: Any, scan_id: str, query: dict[str, Any]) -> list[dict[str, Any]]:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0, "id": 1, "scan_type": 1})
    return await findings_of(db, scan or {"id": scan_id}, query)


def policy_of(scan: dict[str, Any]) -> dict[str, Any]:
    if not scan.get("profile"):
        return {}
    try:
        policy = get_profile(scan["profile"]).gate.model_dump()
    except UnknownProfileError:
        return {}  # profile removed since the scan ran: fall back to the default gate
    return {**policy, "fail_on_severities": list(policy["fail_on_severities"])}


async def verdict(db: Any, scan: dict[str, Any]) -> dict[str, Any]:
    """Deterministic pass or fail; never influenced by an LLM."""
    # Also read what a person dismissed (reported as exempted) and what only a
    # model or a rule's record demoted: neither must open the gate.
    policy = policy_of(scan)
    considered: list[dict[str, Any]] = [
        CONFIRMED_QUERY,
        {"triage_status": "false_positive"},
        {"review_source": {"$in": ["llm", "memory"]}},
    ]
    if policy.get("fail_on_kev", True):
        considered.append({"kev": True})  # known exploited counts wherever it was filed
    findings = await findings_of(db, scan, {"$or": considered})
    if is_pull_request(scan):
        new = [f for f in findings if f.get("pull_request_role") == "new"]
        return evaluate_gate(scan, new, policy)
    return evaluate_gate(scan, findings, policy, access=await access_changes(db, scan))
