"""Live DAST / Recon / API scan orchestrator with endpoint auto-discovery.

This module holds the scan's sequence and its stop handling. The checks are in ``live_probes`` /
``live_external``, ``live_run`` keeps findings and stage results, ``live_finish`` writes the ending.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import httpx

from engines.api_testing.ledger import tagged
from engines.api_testing.scan_access import graphql_run_fields, run_graphql_suite
from engines.api_testing.scan_support import (  # noqa: F401 — schemathesis_identities re-exported
    new_request_ledger,
    protected_candidates,
    scan_http_client,
    schemathesis_identities,
)
from engines.feature_tiers import experimental_enabled
from engines.specialized.graphql_ws_scanner import GraphQLScanner
from services.api_catalog import known_routes
from services.dast_discovery import (
    _build_auth_headers,
    _harvest_templates,
    crawl_same_origin,
    discover_endpoints,
)
from services.dast_web_checks import _check_cors_reflection, _check_security_headers, page_findings
from services.live_context import LiveContext
from services.live_external import EXTERNAL
from services.live_finish import finish, recorded_status
from services.live_outcome import NOTHING_TESTED, StageOutcome, read_engine_status
from services.live_policy import production_read_only
from services.live_probes import PROBES
from services.live_run import LiveRun
from services.login_check import LoginCheck
from services.recon_guard import validate_nuclei_templates
from services.scan_control import ScanAborted, ScanControl
from services.scan_control import register as register_control
from services.scan_control import release as release_control
from services.scan_logins import check_logins
from services.scan_state import TERMINAL_STATES
from services.target_health import TargetHealth
from services.webhooks import dispatch_webhook_event

logger = logging.getLogger(__name__)

_INTERNAL_ERROR = "The live scan failed because of an internal error"
_INTERRUPTED = "The live scan was interrupted before it finished, for example by a server restart"


@production_read_only
async def run_dast_scan(
    db: Any,
    *,
    scan_id: str,
    repo_id: str,
    target_url: str,
    scan_type: str = "dast",
    profile: str = "safe",
    templates: list[str] | None = None,
    openapi_url: str | None = None,
    auth_config: dict[str, Any] | None = None,
    secondary_auth_config: dict[str, Any] | None = None,
    probe_paths: list[str] | None = None,
    max_crawl_pages: int = 100,
    enable_zap: bool = False,
    enable_schemathesis: bool = False,
    enable_nuclei: bool = False,
    enable_dom_xss: bool = False,
    enable_nosql: bool = False,
    enable_jwt_tampering: bool = False,
    enable_write_access: bool = False,
    enable_access_suite: bool = False,
    injection_classes: Sequence[str] | None = None,
    repo_path: str | None = None,
    admin_auth_config: dict[str, Any] | None = None,
    zap_scanner: Any = None,
    schemathesis_scanner: Any = None,
    allow_private: bool = False,
    http_client: httpx.AsyncClient | None = None,
    control: ScanControl | None = None,
    production_steps: Sequence[str] = (),  # both set by production_read_only
    skipped_runs: Sequence[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Execute endpoint discovery + authenticated probes + optional ZAP/Schemathesis.

    The scan stops at its next stage boundary when an operator cancels it or it
    runs out of wall-clock budget (``services.scan_control``); its own terminal
    write never overwrites that verdict.
    """
    options = {k: v for k, v in locals().items() if k not in ("db", "control")}
    return await _claim_and_scan(db, options, control)


async def _claim_and_scan(db: Any, options: dict[str, Any], control: ScanControl | None) -> dict[str, Any]:
    scan_id, repo_id, target_url = options["scan_id"], options["repo_id"], options["target_url"]
    # A scan cancelled while it was still queued must not be flipped back to running.
    started = await db.scans.update_one(
        {"id": scan_id, "status": {"$nin": list(TERMINAL_STATES)}}, {"$set": {"status": "running"}}
    )
    control = control or register_control(scan_id)
    if not getattr(started, "matched_count", 1):
        release_control(scan_id)
        ended = await recorded_status(db, scan_id, fallback="cancelled")
        logger.info("DAST scan %s was already %s before it started", scan_id, ended)
        return {"scan_id": scan_id, "status": ended, "reason": "the scan ended before it started"}
    ctx = LiveContext(db=db, auth_headers=_build_auth_headers(options["auth_config"]), **options)
    # Task 2.6: every in-process probe request goes through one guarded client (allowlist, DNS pinning,
    # rate limit, X-FortKnoxx-Scan marker). ZAP, Schemathesis and Nuclei are processes of their own.
    owns_client = ctx.http_client is None
    try:
        ctx.request_ledger = await new_request_ledger(db, repo_id)  # task 2.3
        if owns_client:
            ctx.http_client = scan_http_client(
                scan_id, target_url, allow_private=ctx.allow_private, ledger=ctx.request_ledger)  # fmt: skip
        # A cancel must stop traffic now, not at the next stage boundary.
        control.bind_client(ctx.http_client)
        return await _scan(ctx, control)
    finally:
        release_control(scan_id)
        await ctx.end_callbacks()
        if owns_client and ctx.http_client is not None:
            await ctx.http_client.aclose()


async def _scan(ctx: LiveContext, control: ScanControl) -> dict[str, Any]:
    run = LiveRun(ctx.db, ctx.scan_id, ctx.repo_id, control, ctx.request_ledger)
    login = LoginCheck(ctx.http_client, ctx.target_url, ctx.auth_config, ctx.secondary_auth_config)
    health = TargetHealth(ctx.http_client, ctx.target_url, login_headers=ctx.auth_headers,
                          api_paths=ctx.probe_paths or (), login=login)  # fmt: skip
    run.written = health.written
    run.runs.extend(dict(r) for r in ctx.skipped_runs)  # steps withheld on production
    error = ""
    try:
        await _stages(ctx, run, health)
        stopped = None
    except ScanAborted as stop:
        logger.info("DAST scan %s stopped: %s", ctx.scan_id, stop)
        stopped = (stop.state, str(stop))
    except asyncio.CancelledError:
        await _interrupted(ctx, run, health)
        raise
    except Exception as exc:  # noqa: BLE001
        if aborted := control.stop_reason():  # what a stop made the running code raise, or a bug beside it
            logger.warning("DAST scan %s raised while stopping", ctx.scan_id, exc_info=exc)
            stopped = (aborted.state, str(aborted))
        else:
            logger.exception("DAST orchestrator failed for scan %s", ctx.scan_id)
            stopped, error = ("failed", _INTERNAL_ERROR), str(exc)
    try:
        written = await _finish(ctx, run, health, stopped)
    except Exception as exc:  # noqa: BLE001 - a scan must never be left "running"
        logger.exception("Could not write the ending of live scan %s", ctx.scan_id)
        written, stopped, error = await _fallback_ending(ctx, control, stopped, exc)
    finally:
        health.close()
    if error:
        # ``error_message`` is what the UI and the queue read; ``error`` is kept for older readers.
        await ctx.db.scans.update_one({"id": ctx.scan_id}, {"$set": {"error": error}})
    return await _announce(ctx, run, written, stopped, error)


async def _fallback_ending(
    ctx: LiveContext, control: ScanControl, stopped: tuple[str, str] | None, exc: Exception
) -> tuple[dict[str, Any], tuple[str, str], str]:
    """The ending could not be written in full. The findings are stored already; a stop keeps its verdict."""
    stop = control.stop_reason()
    ending = stopped or ((stop.state, str(stop)) if stop else ("failed", _INTERNAL_ERROR))
    settled = await ctx.db.scans.update_one(
        {"id": ctx.scan_id, "status": {"$nin": [s for s in TERMINAL_STATES if s != ending[0]]}},
        {"$set": {"status": ending[0], "error_message": ending[1], "scan_completeness": "PARTIAL",
                  "completed_at": datetime.now(UTC).isoformat()}},
    )  # fmt: skip
    status = ending[0]
    if not getattr(settled, "matched_count", 1):
        status = await recorded_status(ctx.db, ctx.scan_id, fallback=ending[0])
    return {"status": status}, ending, "" if ending[0] in ("cancelled", "timed_out") else str(exc)


async def _finish(
    ctx: LiveContext, run: LiveRun, health: TargetHealth, stopped: tuple[str, str] | None
) -> dict[str, Any]:
    if ctx.logins is not None:
        ctx.logins.mark(run.runs, jwt=ctx.enable_jwt_tampering and bool(ctx.auth_config),
                        write=ctx.enable_write_access and bool(ctx.auth_config and ctx.secondary_auth_config))  # fmt: skip
    return await finish(run, tier=ctx.profile, health=health, harvested=ctx.harvested,
                        discovery=ctx.discovery, crawled=ctx.crawled, stopped=stopped)  # fmt: skip


async def _interrupted(ctx: LiveContext, run: LiveRun, health: TargetHealth) -> None:
    """The task was cancelled. A queued scan nobody cancelled stays open, for its worker to run again or give up."""
    scan = await ctx.db.scans.find_one({"id": ctx.scan_id}, {"_id": 0}) or {}
    if scan.get("status") == "cancelled":
        await _finish(ctx, run, health, ("cancelled", "the scan was cancelled"))
    elif not scan.get("job"):
        await _finish(ctx, run, health, ("failed", _INTERRUPTED))
    else:
        await run.save_progress()  # what may be left on the target must not wait for the next attempt


async def _announce(
    ctx: LiveContext, run: LiveRun, written: dict[str, Any], stopped: tuple[str, str] | None, error: str
) -> dict[str, Any]:
    status = written["status"]
    event = {"scan_id": ctx.scan_id, "repo_id": ctx.repo_id, "status": status}
    if error:
        return {"scan_id": ctx.scan_id, "status": status, "error": error}
    if stopped:
        await dispatch_webhook_event(ctx.db, "scan.completed", event)
        return {"scan_id": ctx.scan_id, "status": status, "reason": stopped[1]}
    await dispatch_webhook_event(ctx.db, "scan.completed", {**event, "findings": len(run.findings)})
    return {
        "scan_id": ctx.scan_id,
        "status": status,
        "findings_count": len(run.findings),
        "coverage_ledger": written["coverage_ledger"],
        "attack_chains": written["attack_chains"],
        "reason": written.get("error_message", ""),
        "warnings": written.get("warnings", []),
    }


async def _stages(ctx: LiveContext, run: LiveRun, health: TargetHealth) -> None:
    if ctx.scan_type == "recon_nuclei" or ctx.enable_nuclei:
        ctx.nuclei_templates = validate_nuclei_templates(ctx.templates)
    await run.start()
    await run.control.checkpoint(ctx.db, "endpoint discovery")
    await health.check()
    await _discover(ctx, run)
    # Saved test users are verified once, here; every later stage acts with what this leaves.
    ctx.logins = await check_logins(
        ctx.db, ctx.repo_id, ctx.target_url, ctx.http_client, (ctx.auth_config, ctx.secondary_auth_config),
        ctx.harvested, ctx.discovery["graphql_urls"])  # fmt: skip
    health.login.settle(ctx.logins.verified, ctx.logins.problems)
    await _check_login(ctx, run, health)
    for name, label, plan in PROBES:
        await _planned(ctx, run, name, label, plan(ctx, run))
    if (ctx.discovery or {}).get("graphql_urls"):
        await run.stage("GraphQLScanner", "the GraphQL scanner", lambda: _graphql(ctx))
    for name, label, plan in EXTERNAL:
        await _planned(ctx, run, name, label, plan(ctx, run))
    await _check_login(ctx, run, health)
    await health.check()
    await _note_nothing_to_test(ctx, run)


async def _check_login(ctx: LiveContext, run: LiveRun, health: TargetHealth) -> None:
    await run.control.checkpoint(ctx.db, "the login check")
    if not health.login.given or not health.answers_now:
        return
    found = ctx.get_urls + list(ctx.probe_paths or [])
    await health.login.run(await protected_candidates(ctx.db, ctx.repo_id, found))


async def _planned(ctx: LiveContext, run: LiveRun, name: str, label: str, plan: Any) -> None:
    if isinstance(plan, str):
        run.not_run(name, plan)
    elif plan is not None:
        await run.stage(name, label, plan)


async def _discover(ctx: LiveContext, run: LiveRun) -> None:
    """Without a discovered target nothing else can run, so a failure here fails the scan."""
    headers = ctx.auth_headers or None
    ctx.discovery = await discover_endpoints(
        ctx.target_url, allow_private=ctx.allow_private, headers=headers, http_client=ctx.http_client
    )
    ctx.crawled = await crawl_same_origin(
        ctx.target_url, max_pages=ctx.max_crawl_pages, headers=headers, http_client=ctx.http_client
    )
    run.record("EndpointDiscovery", StageOutcome())

    async def header_checks() -> list[dict[str, Any]]:
        found = _check_security_headers(ctx.target_url, ctx.discovery["root_headers"])
        found += page_findings(ctx.crawled)
        return found + await _check_cors_reflection(
            ctx.target_url, headers=headers, http_client=ctx.http_client
        )

    await run.stage("HeaderProbe", "the header checks", header_checks)
    ctx.harvested = await _harvest_templates(ctx.target_url, ctx.auth_headers, ctx.http_client)
    ctx.request_ledger.add_templates(ctx.harvested)


async def _graphql(ctx: LiveContext) -> StageOutcome:
    urls, headers = ctx.discovery["graphql_urls"], ctx.fresh_headers
    report: dict[str, Any] = {}
    scanner = GraphQLScanner(allow_private=ctx.allow_private)
    found: list[dict[str, Any]] = []
    for url in urls:
        found += await tagged("graphql", scanner.scan(url, headers=headers, http_client=ctx.http_client))
    if ctx.auth_config and experimental_enabled("graphql_checks"):  # ADR-014: opt-in
        found += await run_graphql_suite(
            ctx.db, ctx.repo_id, urls, ctx.http_client, ctx.auth_config, ctx.secondary_auth_config,
            report=report)  # fmt: skip
    return read_engine_status(StageOutcome(found), graphql_run_fields(report))


async def _note_nothing_to_test(ctx: LiveContext, run: LiveRun) -> None:
    """A first scan of an application that shows no route has only looked at its front page."""
    found = ctx.discovery or {}
    if (ctx.harvested or found.get("graphql_urls") or found.get("openapi_urls") or ctx.probe_paths
            or ctx.form_urls or len(ctx.crawled) > 1 or ctx.zap_enabled or ctx.nuclei_templates is not None):  # fmt: skip
        return
    try:
        known = await known_routes(ctx.db, ctx.repo_id)
    except Exception as exc:  # noqa: BLE001 - unknown is not the same as empty
        logger.warning("route inventory unavailable for scan %s: %s", ctx.scan_id, exc)
        return
    if not known:
        run.not_run("Routes", NOTHING_TESTED)
