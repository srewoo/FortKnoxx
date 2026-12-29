"""Run every scanner in the catalogue and feed results to the aggregator."""

from __future__ import annotations

import asyncio
import functools
import logging
import os
from typing import Any

from scanners.repo_controls import report_repo_controls
from services.finding_paths import normalise_paths
from services.scan_aggregator import ScanAggregator

from . import checkpoints
from .catalog_runtime import AI_SCANNERS, RUNTIME_SCANNERS
from .catalog_static import COMPLIANCE_SCANNERS, STATIC_SCANNERS
from .schedule import Slots, configured_concurrency
from .spec import DEFAULT_TIMEOUT_S, ScannerSpec
from .tracking import ScanContext, run_scanner_with_tracking

logger = logging.getLogger(__name__)

ALL_SCANNERS: tuple[ScannerSpec, ...] = STATIC_SCANNERS + RUNTIME_SCANNERS + COMPLIANCE_SCANNERS + AI_SCANNERS
DATAFLOW_DETECTOR = "fortknoxx_dataflow"

# Aggregator method -> scanners whose findings it ingests, in the order the
# findings were always aggregated (dedup keeps the first occurrence).
AGGREGATION: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("add_semgrep", ("semgrep",)),
    ("add_gitleaks", ("gitleaks",)),
    ("add_trivy", ("trivy",)),
    ("add_checkov", ("checkov",)),
    ("add_bandit", ("bandit",)),
    ("add_dataflow", (DATAFLOW_DETECTOR,)),
    ("add_trufflehog", ("trufflehog",)),
    ("add_grype", ("grype",)),
    ("add_eslint", ("eslint",)),
    ("add_brakeman", ("brakeman",)),
    ("add_njsscan", ("njsscan",)),
    ("add_codeql", ("codeql",)),
    ("add_quality", ("pylint", "flake8", "radon", "shellcheck", "hadolint", "sqlfluff", "pydeps")),
    ("add_nuclei", ("nuclei",)),
    (
        "add_enhanced_security",
        (
            "snyk",
            "cross_file",
            "gosec",
            "spotbugs",
            "pyre",
            "zap",
            "api_fuzzer",
            "horusec",
            "schemathesis",
            "garak",
            "promptfoo",
            "prowler",
            "kube_bench",
            "kube_hunter",
            "kics",
            "kubescape",
            "agent_skill_scanner",
            "ci_workflow_scanner",
            "dependency_confusion_scanner",
        ),
    ),
    ("add_dep_audit", ("pip_audit", "npm_audit", "osv_scanner")),
    ("add_compliance", ("syft",)),
    ("add_business_logic", ("business_logic",)),
    ("add_llm_security", ("llm_security",)),
    ("add_auth_scanner", ("auth_scanner",)),
)


async def run_spec(spec: ScannerSpec, ctx: ScanContext) -> list:
    enabled = spec.enabled(ctx)
    skip = spec.precondition(ctx) if enabled and spec.precondition else None
    installed, broken = await spec.cannot_run() if enabled and not skip else (True, None)

    narrowed: list[str] = []

    async def scan() -> list:
        narrowed.extend(await asyncio.to_thread(report_repo_controls, spec.name, ctx.repo_path))
        return await spec.run(ctx)

    found = await run_scanner_with_tracking(
        spec.name,
        scan,
        ctx.report,
        enabled=enabled,
        available=installed,
        broken=broken,
        timeout_seconds=spec.timeout_for(ctx),
        skip_reason=skip,
    )
    if narrowed:
        ctx.report.scanner_details[spec.name]["repository_ignore_files"] = narrowed
    return found


def _dataflow_skip_reason(ctx: ScanContext) -> str | None:
    if os.environ.get("FORTKNOXX_DATAFLOW_VERIFY", "1") == "0":
        return "disabled by FORTKNOXX_DATAFLOW_VERIFY=0"
    if ctx.categories and "sast" not in ctx.categories:
        return "sast not in scan categories"
    return None


async def run_dataflow_detector(ctx: ScanContext) -> list:
    """Interprocedural Java taint detector: finds flows across method and file
    boundaries, which Semgrep OSS taint (intraprocedural) cannot."""

    async def detect() -> list:
        from engines.triage.dataflow.detector import scan_java

        return await asyncio.to_thread(scan_java, ctx.repo_path)

    return await run_scanner_with_tracking(
        DATAFLOW_DETECTOR,
        detect,
        ctx.report,
        timeout_seconds=DEFAULT_TIMEOUT_S,
        skip_reason=_dataflow_skip_reason(ctx),
    )


async def refresh_route_inventory(db: Any, ctx: ScanContext) -> None:
    """Route inventory for live API tests and the catalogue; best-effort."""
    try:
        from services.api_catalog import refresh_code_routes

        counts = await refresh_code_routes(db, ctx.repo_id, ctx.repo_path)
        logger.info("API route inventory refreshed: %s", counts)
        from services.request_shapes import refresh_code_shapes

        shapes = await refresh_code_shapes(db, ctx.repo_id, ctx.repo_path)
        logger.info("API request shapes refreshed: %s", shapes)
    except Exception as exc:  # noqa: BLE001 - inventory never fails a scan
        logger.warning("API route inventory refresh failed: %s", exc)


def _expected(ctx: ScanContext) -> list[str]:
    """The scanners this attempt is going to run, in catalogue order."""
    names = [
        spec.name
        for spec in ALL_SCANNERS
        if spec.enabled(ctx) and not (spec.precondition and spec.precondition(ctx))
    ]
    return names if _dataflow_skip_reason(ctx) else [*names, DATAFLOW_DETECTOR]


def _normalise(ctx: ScanContext, scanner: str, results: list) -> dict[str, list[dict]]:
    """One scanner's findings as they would be stored."""
    method = next((method for method, names in AGGREGATION if scanner in names), None)
    aggregator = ScanAggregator(repo_id=ctx.repo_id, scan_id=ctx.scan_id)
    if method:
        getattr(aggregator, method)(list(results))
    found = {bucket: getattr(aggregator, bucket) for bucket in checkpoints.BUCKETS}
    found["vulnerabilities"] = normalise_paths(found["vulnerabilities"], ctx.repo_path)
    if ctx.changes:
        changed = {row["path"] for row in ctx.changes}
        found["vulnerabilities"] = [v for v in found["vulnerabilities"] if v.get("file_path") in changed]
    return found


async def _checkpoint(db: Any, ctx: ScanContext) -> checkpoints.Checkpoint | None:
    try:
        scan = await db.scans.find_one({"id": ctx.scan_id}, {"_id": 0, "commit_sha": 1})
        normalise = functools.partial(_normalise, ctx)
        checkpoint = checkpoints.Checkpoint(db, ctx, (scan or {}).get("commit_sha"), normalise)
        await checkpoint.start(_expected(ctx))
    except Exception:  # the scan can still run; only an early end would lose results
        logger.exception("Cannot store results as scanners finish for scan %s", ctx.scan_id)
        ctx.restored = {}
        return None
    for name, saved in ctx.restored.items():
        ctx.report.record_scanner_result(name, success=True, findings_count=saved.detail["findings_count"])
        ctx.report.scanner_details[name] = saved.detail
    return checkpoint


async def _run_side_by_side(ctx: ScanContext, checkpoint: Any) -> dict[str, list]:
    """Every catalogue scanner, as many at once as the slots allow; results in catalogue order."""
    slots = Slots(configured_concurrency())
    results: dict[str, list] = {}

    async def one(spec: ScannerSpec) -> None:
        async with slots.hold(spec.name):
            results[spec.name] = await run_spec(spec, ctx)
            if checkpoint:
                await checkpoint.save(spec.name, results[spec.name])

    tasks = [asyncio.create_task(one(spec)) for spec in ALL_SCANNERS if spec.name not in ctx.restored]
    try:
        await asyncio.gather(*tasks)
    except BaseException:  # cancel, timeout or the scan taken away: stop the rest too
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    return {s.name: results.get(s.name, []) for s in ALL_SCANNERS}


async def run_all(db: Any, ctx: ScanContext, *, is_main_branch: bool = True) -> dict[str, list]:
    """``is_main_branch`` False: the code isn't merged, so the repository's records stay as they are."""
    checkpoint = await _checkpoint(db, ctx)
    results = await _run_side_by_side(ctx, checkpoint)
    if is_main_branch:
        await refresh_route_inventory(db, ctx)
    if DATAFLOW_DETECTOR not in ctx.restored:
        results[DATAFLOW_DETECTOR] = await run_dataflow_detector(ctx)
        if checkpoint:
            await checkpoint.save(DATAFLOW_DETECTOR, results[DATAFLOW_DETECTOR])
    from . import canary

    await canary.apply(ctx.report, ALL_SCANNERS, ctx.api_keys)
    _in_catalogue_order(ctx.report)
    return results


def _in_catalogue_order(report: Any) -> None:
    """Scanners finish in any order; what is stored does not depend on it."""
    order = [spec.name for spec in ALL_SCANNERS] + [DATAFLOW_DETECTOR]
    details = report.scanner_details
    report.scanner_details = {n: details[n] for n in order if n in details} | {
        n: d for n, d in details.items() if n not in order
    }


def aggregate(aggregator: Any, results: dict[str, list], restored: dict[str, Any] | None = None) -> None:
    """``restored``: scanners an earlier attempt finished, already in their stored shape."""
    for method, names in AGGREGATION:
        merged: list = []
        for name in names:
            if restored and name in restored:
                restored[name].add_to(aggregator)
            merged.extend(results.get(name, []))
        getattr(aggregator, method)(merged)
