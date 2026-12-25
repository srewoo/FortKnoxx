"""Write how a live scan ended: the ledger, the status and why."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from engines.api_testing.scan_support import record_route_coverage
from services.attack_chain import correlate_attack_chains
from services.coverage_ledger import build_coverage_ledger
from services.live_outcome import COMPLETED, FAILED, PARTIAL, StageOutcome, ending
from services.live_run import LiveRun
from services.scan_state import TERMINAL_STATES
from services.target_health import TargetHealth

logger = logging.getLogger(__name__)

# Stages that send through the guarded client: with no usable answer they tested nothing.
_PROBES = frozenset({"EndpointDiscovery", "HeaderProbe", "MultiRoleProber", "NoSqlProbe", "JwtProbe",
                     "WriteAccessProbe", "AccessSuite", "GraphQLScanner"})  # fmt: skip


def _judge_target(run: LiveRun, health: TargetHealth) -> tuple[str | None, str]:
    verdict, why = health.verdict(target_lost=run.request_ledger.target_lost)
    if verdict == FAILED:
        for entry in run.runs:
            if entry["name"] in _PROBES:
                entry.update(status=FAILED, error=why)
    elif health.refused:
        for entry in run.runs:
            if entry["name"] in _PROBES and entry["status"] == COMPLETED:
                entry.update(status=PARTIAL, error=why)
    if verdict:
        run.record("Target", StageOutcome(status=verdict, reason=why))
    return verdict, why


async def finish(
    run: LiveRun,
    *,
    tier: str,
    health: TargetHealth,
    harvested: list[str],
    discovery: dict[str, Any] | None,
    crawled: list[dict[str, Any]],
    stopped: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """``stopped``: (status, why) for a cancel, a deadline, a crash or an interrupted task."""
    target = _judge_target(run, health)
    if stopped:
        run.record("Scan", StageOutcome(status=PARTIAL, reason=stopped[1]))
        status, why = stopped
    else:
        status, why = ending(run.runs, target)
    await run.settle_earlier(status == COMPLETED, login_shown=health.login.shown)
    ledger = build_coverage_ledger(
        scan_id=run.scan_id, repo_id=run.repo_id, tier=tier, scanner_runs=run.runs, findings=run.findings
    )
    ledger["route_coverage"] = await record_route_coverage(
        run.db, run.repo_id, run.scan_id, run.request_ledger, harvested
    )
    update: dict[str, Any] = {
        **run.counts(),
        "status": status,
        "scan_completeness": ledger["scan_completeness"],
        "coverage_ledger": ledger,
        "attack_chains": correlate_attack_chains(run.findings, discovered_endpoints=discovery or {}),
        "completed_at": datetime.now(UTC).isoformat(),
    }
    if why and status != COMPLETED:
        update["error_message"] = why
    if discovery:
        update["discovered_endpoints"] = {
            **{k: discovery[k] for k in ("graphql_urls", "openapi_urls", "tech_stack")},
            "crawled_pages_count": len(crawled),
            "crawled_urls": [p["url"] for p in crawled],
        }
    update["status"] = await _write(run, update)
    return update


async def _write(run: LiveRun, update: dict[str, Any]) -> str:
    """Store the ending; a cancel written by someone else keeps its verdict."""
    status = str(update["status"])
    query: dict[str, Any] = {"id": run.scan_id}
    if status not in ("cancelled", "timed_out"):
        query["status"] = {"$nin": list(TERMINAL_STATES)}
    written = await run.db.scans.update_one(query, {"$set": update})
    if getattr(written, "matched_count", 1):
        return status
    rest = {k: v for k, v in update.items() if k not in ("status", "error_message", "completed_at")}
    rest["scan_completeness"] = rest["coverage_ledger"]["scan_completeness"] = "PARTIAL"
    await run.db.scans.update_one({"id": run.scan_id}, {"$set": rest})
    return await recorded_status(run.db, run.scan_id, fallback="cancelled")


async def recorded_status(db: Any, scan_id: str, *, fallback: str) -> str:
    """The status already on the scan document, for a write that lost the race."""
    try:
        scan = await db.scans.find_one({"id": scan_id}, {"_id": 0, "status": 1})
    except Exception:  # noqa: BLE001
        logger.warning("could not read the status of scan %s", scan_id, exc_info=True)
        return fallback
    return str((scan or {}).get("status") or fallback)
