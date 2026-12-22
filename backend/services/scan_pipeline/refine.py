"""Post-scan refinement: false-positive filter, validation gate, dataflow
verification, optional LLM triage, context enrichment and the evidence gate.

Order matters: the cheap deterministic passes run before the paid LLM triage
so refuted findings cost nothing.
"""

from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass, field
from typing import Any

from utils.false_positive_filter import filter_false_positives, get_filter_stats

from .tracking import ScanContext

logger = logging.getLogger(__name__)


@dataclass
class Refined:
    vulnerabilities: list[dict]
    review_findings: list[dict] = field(default_factory=list)
    suppressed: list[dict] = field(default_factory=list)
    dataflow_counts: dict = field(default_factory=dict)


def _filter(vulns: list[dict]) -> list[dict]:
    before = len(vulns)
    vulns = filter_false_positives(
        vulns, confidence_threshold="medium", enable_deduplication=True, enable_context_filtering=True
    )
    stats = get_filter_stats(before, len(vulns))
    logger.info(
        "False positive filtering: %d -> %d (%s%% reduction)", before, len(vulns), stats["reduction_percent"]
    )
    return vulns


def _validation_gate(vulns: list[dict]) -> list[dict]:
    """Deterministic 7-question triage; annotates, never removes. Rollback: FORTKNOXX_VALIDATION_GATE=0."""
    if os.environ.get("FORTKNOXX_VALIDATION_GATE", "1") != "1":
        return vulns
    from engines.triage.validation_gate import apply_validation_gate

    return apply_validation_gate(vulns)


async def _dataflow(vulns: list[dict], repo_path: str) -> tuple[list[dict], list[dict], dict]:
    """Refuted SAST findings move to ``suppressed`` (kept for audit). Rollback: FORTKNOXX_DATAFLOW_VERIFY=0."""
    from engines.triage import dataflow_gate

    if not dataflow_gate.enabled():
        return vulns, [], {}
    return await asyncio.to_thread(dataflow_gate.apply_dataflow_verification, vulns, repo_path)


async def _llm_triage(vulns: list[dict], repo_path: str, db: Any) -> list[dict]:
    """Cross-scanner dedup + LLM verdict cache + ignore.yml. Opt-in: FORTKNOXX_TRIAGE=1."""
    if os.environ.get("FORTKNOXX_TRIAGE") != "1":
        return vulns
    from api import deps
    from engines.triage import run_triage

    try:
        before = len(vulns)
        vulns, meta = await run_triage(
            vulns,
            repo_path=repo_path,
            db=db,
            orchestrator=deps.state.llm_orchestrator,
            enable_llm=os.environ.get("FORTKNOXX_TRIAGE_LLM", "1") == "1",
        )
        logger.info(
            "Triage: %d -> %d (cache_hits=%d, llm_calls=%d, suppressed=%d)",
            before,
            len(vulns),
            meta["llm_cache_hits"],
            meta["llm_calls"],
            meta["suppressed_count"],
        )
    except Exception as exc:  # noqa: BLE001 - fall back to the deterministic passes
        logger.exception("Triage pipeline failed, keeping deterministic results: %s", exc)
    return vulns


async def _enrich(vulns: list[dict], ctx: ScanContext) -> list[dict]:
    """Context-aware prioritisation; on failure the original findings are kept."""
    if not os.path.exists(ctx.repo_path):
        return vulns
    from analysis.context_analyzer import ContextAnalyzer

    analyzer = ContextAnalyzer()
    try:
        await asyncio.wait_for(analyzer.analyze_repository_structure(ctx.repo_path), timeout=60)
        enriched = await asyncio.wait_for(
            analyzer.prioritize_vulnerabilities(vulns, ctx.repo_path), timeout=120
        )
    except TimeoutError:
        ctx.report.record_scanner_result("context_analyzer", success=False, error_message="Timed out")
        logger.warning("Context analysis timed out; keeping findings without enrichment")
        return vulns
    except Exception as exc:  # noqa: BLE001 - enrichment is optional
        ctx.report.record_scanner_result("context_analyzer", success=False, error_message=str(exc))
        logger.error("Context analysis failed: %s", exc)
        return vulns
    if not enriched:
        logger.warning("Context analyzer returned no results; keeping original findings")
        return vulns
    return enriched


def _evidence_gate(vulns: list[dict]) -> tuple[list[dict], list[dict]]:
    """CWE severity floors, then location-less/heuristic findings go to a "needs review" tier."""
    from engines.triage import evidence_gate
    from engines.triage.severity_floors import apply_severity_floors

    apply_severity_floors(vulns)
    if not evidence_gate.enabled():
        return vulns, []
    return evidence_gate.apply_evidence_gate(vulns)


async def refine(vulns: list[dict], ctx: ScanContext, db: Any) -> Refined:
    if not vulns:
        return Refined(vulnerabilities=[])
    vulns = _validation_gate(_filter(vulns))
    out = Refined(vulnerabilities=vulns)
    if vulns:
        vulns, out.suppressed, out.dataflow_counts = await _dataflow(vulns, ctx.repo_path)
    if vulns:
        vulns = await _llm_triage(vulns, ctx.repo_path, db)
    if vulns:
        vulns = await _enrich(vulns, ctx)
    if vulns:
        vulns, out.review_findings = _evidence_gate(vulns)
    out.vulnerabilities = vulns
    return out
