"""Run every scanner in the catalogue and feed results to the aggregator."""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

from .catalog_runtime import AI_SCANNERS, RUNTIME_SCANNERS
from .catalog_static import COMPLIANCE_SCANNERS, STATIC_SCANNERS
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


async def _probe(spec: ScannerSpec) -> bool:
    try:
        return await spec.is_available()
    except Exception as exc:  # noqa: BLE001 - a broken probe means "cannot run"
        logger.warning("%s: availability probe failed: %s", spec.name, exc)
        return False


async def run_spec(spec: ScannerSpec, ctx: ScanContext) -> list:
    enabled = spec.enabled(ctx)
    skip = spec.precondition(ctx) if enabled and spec.precondition else None
    available = await _probe(spec) if enabled and not skip else True
    return await run_scanner_with_tracking(
        spec.name,
        lambda: spec.run(ctx),
        ctx.report,
        enabled=enabled,
        available=available,
        timeout_seconds=spec.timeout_for(ctx),
        skip_reason=skip,
    )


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
    except Exception as exc:  # noqa: BLE001 - inventory never fails a scan
        logger.warning("API route inventory refresh failed: %s", exc)


async def run_all(db: Any, ctx: ScanContext, *, is_main_branch: bool = True) -> dict[str, list]:
    """``is_main_branch`` False: the code isn't merged, so the repository's records stay as they are."""
    results: dict[str, list] = {}
    for spec in ALL_SCANNERS:
        results[spec.name] = await run_spec(spec, ctx)
    if is_main_branch:
        await refresh_route_inventory(db, ctx)
    results[DATAFLOW_DETECTOR] = await run_dataflow_detector(ctx)
    from . import canary

    await canary.apply(ctx.report, ALL_SCANNERS, ctx.api_keys)
    return results


def aggregate(aggregator: Any, results: dict[str, list]) -> None:
    for method, names in AGGREGATION:
        merged: list = []
        for name in names:
            merged.extend(results.get(name, []))
        getattr(aggregator, method)(merged)
