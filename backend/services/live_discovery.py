"""The browser crawl, and the script proof after it, as probes of a live scan (ADR-025)."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from engines.api_testing.browser.client_xss import candidates, decide, run_xss, xss_job
from engines.api_testing.browser.container import JobStopped
from engines.api_testing.browser.contract import BrowserLoginFailed
from engines.api_testing.browser.crawl import crawl_job, run_crawl
from engines.api_testing.browser.events import CrawlDone, CrawlRequest
from engines.api_testing.egress import EgressBlocked, EgressPolicy
from engines.api_testing.http import policy_of
from engines.api_testing.scan_support import is_production
from engines.feature_tiers import experimental_enabled
from services.live_context import LiveContext
from services.live_outcome import FAILED, NOT_RUN, PARTIAL, StageOutcome
from services.live_run import LiveRun, Work
from services.observed_routes import as_routes, store
from services.scanner_broker import BrokerError, ScannerBrokerClient, broker_from_env

logger = logging.getLogger(__name__)


def plan_xss(ctx: LiveContext, run: LiveRun) -> Work | str | None:
    if not ctx.enable_client_xss:
        return None
    if not experimental_enabled("client_xss"):
        return "The script proof is off (FORTKNOXX_EXPERIMENTAL=client_xss)."

    async def work() -> StageOutcome:
        if await is_production(ctx.db, ctx.repo_id):
            return StageOutcome(status=NOT_RUN, reason="The script proof never runs on a production target.")
        return await _guarded(lambda: _prove(ctx), "script proof")

    return work


async def _prove(ctx: LiveContext) -> StageOutcome:
    found = candidates(ctx.client_routes)
    if not found:
        return StageOutcome(status=NOT_RUN, reason="The browser crawl saw no page that takes a parameter.")
    policy, broker = _browser(ctx)
    observed, done = await run_xss(broker, xss_job(ctx.target_url, found, policy), policy)
    findings, report = await decide(found, observed)
    outcome = StageOutcome(findings, extra={"client_xss": report})
    if done is None or done.failure or not observed:
        why = (done.failure if done else None) or "no answer from the browser"
        outcome.worsen(PARTIAL if observed else FAILED, f"The script proof did not run to the end ({why}).")
    elif done.stopped_by or report["inconclusive"] or report["tried"] < report["candidates"]:
        outcome.worsen(PARTIAL, "The script proof could not decide every parameter.")
    return outcome


def _browser(ctx: LiveContext) -> tuple[EgressPolicy, ScannerBrokerClient]:
    policy, broker = policy_of(ctx.http_client), broker_from_env()
    if policy is None or broker is None:
        raise BrokerError("no guarded client or no scanner broker")
    return policy, broker


async def _guarded(work: Callable[[], Awaitable[StageOutcome]], what: str) -> StageOutcome:
    try:
        return await work()
    except JobStopped:
        return StageOutcome(status=PARTIAL, reason=f"The scan was stopped during the {what}.")
    except (EgressBlocked, BrowserLoginFailed) as exc:
        return StageOutcome(status=FAILED, reason=f"The {what} could not start: {exc}")
    except BrokerError as exc:
        logger.warning("%s job not run: %s", what, exc)
        return StageOutcome(status=FAILED, reason=f"No browser is available for the {what}.")


def plan(ctx: LiveContext, run: LiveRun) -> Work | str | None:
    if not ctx.enable_browser_crawl:
        return None
    if not experimental_enabled("browser_crawl"):
        return "The browser crawl is off (FORTKNOXX_EXPERIMENTAL=browser_crawl)."

    async def work() -> StageOutcome:
        return await _guarded(lambda: _crawl(ctx), "browser crawl")

    return work


async def _crawl(ctx: LiveContext) -> StageOutcome:
    policy, broker = _browser(ctx)
    users = {"primary": ctx.acting_as("primary"), "secondary": ctx.acting_as("secondary"),
             "admin": ctx.admin_auth_config}  # fmt: skip
    production = await is_production(ctx.db, ctx.repo_id)
    job = crawl_job(ctx.target_url, users, policy, click=not production, max_pages=ctx.max_crawl_pages,
                    seeds=[*ctx.get_urls, *(ctx.probe_paths or [])])  # fmt: skip
    requests, done, rejected, timed_out = await run_crawl(broker, job, policy)
    ctx.client_routes = list(done.addresses) if done else []
    routes = as_routes(requests, ctx.request_ledger.templatize)
    await _share(ctx, routes)
    outcome = StageOutcome(extra={"crawl": _report(job.click, requests, routes, done, rejected)})
    _judge(outcome, requests, done, timed_out)
    return outcome


async def _share(ctx: LiveContext, routes: list[dict[str, Any]]) -> None:
    """The later probes read ``harvested``; the access tests and the catalogue read the collection."""
    reads = [r["template"] for r in routes if r["method"] == "GET" and not r["held"]]
    ctx.harvested = sorted({*ctx.harvested, *reads})
    ctx.request_ledger.add_templates([r["template"] for r in routes])
    if routes:  # a crawl that saw nothing must not erase what an earlier one saw
        await store(ctx.db, ctx.repo_id, routes)


def _report(clicked: bool, requests: list[CrawlRequest], routes: list[dict[str, Any]], done: CrawlDone | None,
            rejected: int) -> dict[str, Any]:  # fmt: skip
    return {
        "identities": [i.model_dump(exclude={"code_period"}) for i in done.identities] if done else [],
        "requests_seen": len(requests),
        "routes": len(routes),
        "held_writes": sum(r.held == "write" for r in requests),
        "held_by_name": sum(r.held == "side_effect_name" for r in requests),
        "blocked_hosts": done.blocked_hosts if done else {},
        "lines_rejected": rejected,
        "clicked": clicked,
    }


def _judge(
    outcome: StageOutcome, requests: list[CrawlRequest], done: CrawlDone | None, timed_out: bool
) -> None:
    """Completed only when every user's pages loaded and no budget cut the walk short."""
    if done is None:
        why = "ran out of time" if timed_out else "ended without a summary"
        outcome.worsen(PARTIAL if requests else FAILED, f"The browser crawl {why}.")
        return
    if done.failure or not any(i.loaded for i in done.identities):
        why = done.failure or "; ".join(f"{i.name}: {i.reason or 'no page loaded'}" for i in done.identities)
        outcome.worsen(PARTIAL if requests else FAILED, f"The browser crawl saw too little ({why}).")
        return
    short = [f"{i.name}: {i.reason or i.stopped_by or 'no page loaded'}" for i in done.identities
             if not i.loaded or i.stopped_by]  # fmt: skip
    if short:
        outcome.worsen(PARTIAL, f"The browser crawl did not see everything ({'; '.join(short)}).")
