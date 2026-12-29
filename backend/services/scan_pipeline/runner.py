"""Repository scan orchestration: prepare, run scanners, refine, persist."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from services import hidden_findings, sbom_store, scan_queue
from services.scan_categories import apply_categories
from services.scan_state import ScanState, promised_scanners
from settings.custom_endpoint import load_endpoint
from settings.manager import settings_manager
from utils.checkout_links import removed_count
from utils.scan_limits import RepoAnalyzer, get_scan_limits
from utils.scanner_health import ScanExecutionReport
from utils.scanner_lifecycle import scanner_scope

from . import checkpoints, persist, salvage
from .collect import aggregate, run_all
from .refine import Refined, refine
from .tracking import ScanContext

logger = logging.getLogger(__name__)


def _repo_stats_doc(stats: Any) -> dict:
    return {
        "total_files": stats.total_files,
        "total_size_mb": round(stats.total_size_mb, 2),
        "source_files": stats.source_files,
        "test_files": stats.test_files,
        "security_relevant_files": stats.security_relevant_files,
        "languages": stats.languages_detected,
        "is_large_repo": stats.is_large_repo,
        "estimated_scan_time_minutes": stats.estimated_scan_time_minutes,
    }


async def _scoped_settings(
    db: Any, scan_id: str, repo_path: str, tier: str | None, categories: tuple[str, ...],
    also: tuple[str, ...],
):  # fmt: skip
    """User's saved scanner settings, narrowed for this scan only by tier and categories.

    ``also``: flags the narrowing must leave as the user saved them.
    """
    saved = settings = await settings_manager.get_scanner_settings()
    if tier:
        from engines.tiers import apply_tier, resolve_tier

        decision = resolve_tier(tier, repo_path)
        settings = apply_tier(settings, decision.tier)
        logger.info(
            "Tier resolved: %s (reason=%s, diff_lines=%d, forced=%s)",
            decision.tier,
            decision.reason,
            decision.diff_lines,
            decision.forced,
        )
        await db.scans.update_one(
            {"id": scan_id},
            {
                "$set": {
                    "tier": decision.tier,
                    "tier_reason": decision.reason,
                    "tier_diff_lines": decision.diff_lines,
                }
            },
        )
    if categories:
        # Category-scoped scan: only those scanners run; never enables one the user turned off.
        settings = apply_categories(settings, categories)
        await db.scans.update_one({"id": scan_id}, {"$set": {"categories": list(categories)}})
    if also:
        settings = settings.model_copy(update={flag: getattr(saved, flag) for flag in also})
    return settings


async def prepare(
    db: Any,
    repo_id: str,
    scan_id: str,
    repo_path: str,
    report: Any,
    tier: str | None,
    categories: tuple[str, ...],
    also: tuple[str, ...] = (),
) -> ScanContext:
    await scan_queue.write(db, scan_id, {"status": ScanState.RUNNING.value})
    limits = get_scan_limits()
    stats = RepoAnalyzer(limits).analyze_repo(repo_path)
    logger.info(
        "Repository analysis: %d files, %.1fMB, languages: %s",
        stats.total_files,
        stats.total_size_mb,
        stats.languages_detected,
    )
    for warning in stats.warnings:
        logger.warning(warning)
    await db.scans.update_one({"id": scan_id}, {"$set": {"repo_stats": _repo_stats_doc(stats)}})
    settings = await _scoped_settings(db, scan_id, repo_path, tier, categories, also)
    return ScanContext(
        repo_id=repo_id,
        scan_id=scan_id,
        repo_path=repo_path,
        settings=settings,
        limits=limits,
        repo_stats=stats,
        report=report,
        api_keys=await settings_manager.get_api_keys() or {},
        custom_llm=await load_endpoint(settings_manager),
        categories=tuple(categories),
    )


@dataclass
class Analysis:
    refined: Refined
    results: dict[str, list]
    quality: list[dict]
    compliance: list[dict]
    severity_counts: dict[str, int]


async def analyse(
    db: Any,
    ctx: ScanContext,
    *,
    keep: Callable[[list[dict]], list[dict]] | None = None,
    is_main_branch: bool = True,
) -> Analysis:
    """Run the scanners and refine what they found. ``keep`` narrows the raw findings first."""
    from engines.triage.inline_suppression import split_inline_suppressed
    from services.finding_paths import normalise_paths
    from services.scan_aggregator import ScanAggregator
    from services.unreadable import inside_checkout

    async with scanner_scope():
        results = await run_all(db, ctx, is_main_branch=is_main_branch)
    aggregator = ScanAggregator(repo_id=ctx.repo_id, scan_id=ctx.scan_id)
    await scan_queue.write(db, ctx.scan_id, {"status": ScanState.NORMALIZING.value})
    aggregate(aggregator, results, ctx.restored)
    for name, saved in ctx.restored.items():  # only counted from here on
        results[name] = [None] * saved.detail.get("findings_count", 0)
    unread = inside_checkout(aggregator.unreadable, ctx.repo_path)
    if keep:
        # One that names no file may be about a changed one.
        unread = keep([r for r in unread if r["file_path"]]) + [r for r in unread if not r["file_path"]]
        aggregator.vulnerabilities = keep(normalise_paths(aggregator.vulnerabilities, ctx.repo_path))
    async with scanner_scope():  # refining runs govulncheck: stopped before the checkout is removed
        refined = await refine(aggregator.vulnerabilities, ctx, db)
    refined.suppressed += unread
    aggregator.vulnerabilities = refined.vulnerabilities
    aggregator.recompute_severity_counts()
    quality, muted_quality = split_inline_suppressed(aggregator.quality_issues)
    compliance, muted_compliance = split_inline_suppressed(aggregator.compliance_issues)
    refined.suppressed += muted_quality + muted_compliance
    return Analysis(refined, results, quality, compliance, aggregator.severity_counts)


async def _execute(db: Any, ctx: ScanContext, required_scanners: tuple[str, ...]) -> None:
    ctx.required = promised_scanners(required_scanners, ctx.categories, ctx.settings)
    found = await analyse(db, ctx)
    await scan_queue.write(db, ctx.scan_id, {"storing_since": time.time()})  # still ours?
    await persist.store_findings(db, found.refined, found.quality, found.compliance)
    await hidden_findings.store(db, ctx.scan_id, ctx.repo_id, found.refined)
    completion = persist.build_completion(
        ctx.report,
        found.refined,
        found.severity_counts,
        found.quality,
        found.compliance,
        found.results,
        required_scanners=ctx.required,
        total_files=persist.count_files(ctx.repo_path),
        removed_links=removed_count(ctx.repo_path),
    )
    completion["cross_file"] = ctx.cross_file
    await sbom_store.save(db, ctx.repo_id, ctx.scan_id, ctx.cyclonedx)
    await persist.finish(db, ctx.repo_id, ctx.scan_id, completion)
    await checkpoints.delete(db, ctx.scan_id)


async def _end(
    db: Any,
    repo_id: str,
    scan_id: str,
    repo_path: str,
    state: ScanState,
    message: str,
    report: ScanExecutionReport | None = None,
) -> None:
    """A scan that did not finish: keep what was stored, else just record how it ended."""
    if not await salvage.finish(db, repo_id, scan_id, state, message, repo_path=repo_path):
        await persist.mark_ended(db, repo_id, scan_id, state.value, message, report)


async def _keep_if_cancelled(db: Any, repo_id: str, scan_id: str, repo_path: str) -> None:
    """Does nothing unless a person cancelled the scan: a stopping server runs it again."""
    message = "The scan was cancelled"
    await salvage.finish(db, repo_id, scan_id, ScanState.CANCELLED, message, repo_path=repo_path)


async def _scan(
    db: Any,
    repo_id: str,
    scan_id: str,
    repo_path: str,
    tier: str | None,
    required_scanners: tuple[str, ...],
    categories: tuple[str, ...],
) -> None:
    report = ScanExecutionReport(scan_id=scan_id)
    try:
        ctx = await prepare(db, repo_id, scan_id, repo_path, report, tier, categories)
        await _execute(db, ctx, required_scanners)
    except (scan_queue.ScanTakenAway, asyncio.CancelledError):
        await _keep_if_cancelled(db, repo_id, scan_id, repo_path)
        raise
    except TimeoutError:
        logger.error("Scan %s timed out", scan_id)
        message = "Scan exceeded maximum allowed time"
        await _end(db, repo_id, scan_id, repo_path, ScanState.TIMED_OUT, message, report)
    except Exception as exc:  # noqa: BLE001 - recorded on the scan; the background task must not crash
        logger.exception("Error processing scan %s", scan_id)
        await _end(db, repo_id, scan_id, repo_path, ScanState.FAILED, str(exc), report)


async def process_scan_results(
    db: Any,
    repo_id: str,
    scan_id: str,
    repo_path: str,
    *,
    tier: str | None = None,
    required_scanners: tuple[str, ...] = (),
    categories: tuple[str, ...] = (),
) -> None:
    """Run a full repository scan and record the outcome. Raises only ScanTakenAway.

    ``tier`` (fast | deep | auto) and ``categories`` narrow the user's saved
    scanner settings for this scan only.
    """
    try:
        await _scan(db, repo_id, scan_id, repo_path, tier, required_scanners, categories)
    finally:
        persist.cleanup(repo_path)


async def process_scan_with_timeout(
    db: Any,
    repo_id: str,
    scan_id: str,
    repo_path: str,
    *,
    tier: str | None = None,
    required_scanners: tuple[str, ...] = (),
    timeout_override: int | None = None,
    categories: tuple[str, ...] = (),
) -> None:
    """Enforce the total scan timeout so a scan can never run indefinitely."""
    total = timeout_override or get_scan_limits().total_scan_timeout
    try:
        async with scanner_scope(scan_id):
            work = _scan(db, repo_id, scan_id, repo_path, tier, required_scanners, categories)
            await asyncio.wait_for(work, timeout=total)
    except TimeoutError:
        logger.error("Scan %s exceeded total timeout of %ss", scan_id, total)
        message = f"Scan exceeded maximum allowed time ({total}s)"
        # The checkout is still there, so the findings are triaged like any others.
        await _end(db, repo_id, scan_id, repo_path, ScanState.TIMED_OUT, message)
    finally:
        persist.cleanup(repo_path)
