"""Post-scan refinement: from raw scanner output to findings worth a person's time.

Order matters. Paths, packages and secrets are identified first, because
merging compares them; the deterministic passes run before the paid LLM review,
so refuted findings cost nothing; people's decisions outrank all of them.
"""

from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass, field
from typing import Any

from services.finding_paths import normalise_paths
from services.normalisation import normalize_severity
from utils.false_positive_filter import filter_false_positives, get_filter_stats

from .tracking import ScanContext

logger = logging.getLogger(__name__)


@dataclass
class Refined:
    vulnerabilities: list[dict]
    review_findings: list[dict] = field(default_factory=list)
    suppressed: list[dict] = field(default_factory=list)
    dataflow_counts: dict = field(default_factory=dict)
    review_stats: dict = field(default_factory=dict)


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


async def _placeholders(vulns: list[dict], repo_path: str) -> tuple[list[dict], list[dict]]:
    """Dummy keys go to ``suppressed``. Before dedup, which would merge a dummy with a real key next to it."""
    from engines.triage import placeholder_secrets

    if not placeholder_secrets.enabled():
        for vuln in vulns:
            vuln.pop("suppressed_reason", None)
        return vulns, []
    known = [v for v in vulns if v.get("suppressed_reason")]  # the scanner saw the full value
    vulns = [v for v in vulns if not v.get("suppressed_reason")]
    kept, dummies = await asyncio.to_thread(placeholder_secrets.split_placeholders, vulns, repo_path)
    dummies = known + dummies
    logger.info("Placeholder secrets suppressed: %d", len(dummies))
    return kept, dummies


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


def _ignore_rules(vulns: list[dict], repo_path: str) -> tuple[list[dict], list[dict]]:
    """The repository's own .fortknoxx/ignore.yml; matches go to ``suppressed`` with the justification."""
    from engines.triage.cwe_map import canonical_cwe_family
    from engines.triage.ignore import apply_ignore_rules

    for vuln in vulns:
        vuln.setdefault("cwe_family", canonical_cwe_family(str(vuln.get("cwe") or "") or None))
    kept, meta = apply_ignore_rules(vulns, repo_path)
    ignored = [
        {
            **m["finding"],
            "suppressed_reason": f"ignore.yml: {m['rule'].get('justification') or 'no reason given'}",
        }
        for m in meta["suppressed"]
    ]
    return kept, ignored


async def _remember_decisions(vulns: list[dict], repo_id: str, db: Any) -> int:
    """Earlier human decisions about the same findings. Rollback: FORTKNOXX_TRIAGE_MEMORY=0."""
    if db is None or os.environ.get("FORTKNOXX_TRIAGE_MEMORY", "1") == "0":
        return 0
    from services.triage_memory import apply_decisions, load_decisions

    try:
        return apply_decisions(vulns, await load_decisions(db, repo_id))
    except Exception:  # noqa: BLE001 - without the memory findings are shown again, which is the safe side
        logger.exception("Could not load earlier triage decisions")
        return 0


async def _reachability(vulns: list[dict], repo_path: str) -> dict:
    """govulncheck for vulnerable Go packages. Rollback: FORTKNOXX_REACHABILITY=0."""
    if os.environ.get("FORTKNOXX_REACHABILITY", "1") == "0":
        return {}
    from engines.triage.advisories import is_dependency
    from engines.triage.reachability import apply_go_reachability
    from scanners import go_reachability

    if not any(is_dependency(v) and str(v.get("file_path")).endswith(("go.mod", "go.sum")) for v in vulns):
        return {}
    result = await go_reachability.analyse(repo_path)
    counts = apply_go_reachability(vulns, result)
    status = "unavailable" if result is None else "complete" if result.complete else "partial"
    if result is not None and result.error:
        logger.warning("Go reachability is incomplete: %s", result.error)
    logger.info("Go reachability (%s): %s", status, counts)
    return {"go": {"status": status, **counts}}


async def _llm_review(vulns: list[dict], repo_path: str, db: Any) -> dict:
    from api import deps

    from .llm_review import llm_review

    return await llm_review(vulns, repo_path, db, deps.state.llm_orchestrator)


async def _risk_scores(vulns: list[dict], repo_id: str, db: Any) -> list[dict]:
    """Severity, exploit likelihood (EPSS), known exploitation (KEV) and reachability in one number."""
    if db is None or not vulns:
        return vulns
    from services.contextual_risk import prioritize

    try:
        repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0}) or {}
        return await asyncio.wait_for(prioritize(vulns, repo.get("risk_context") or {}, db=db), timeout=60)
    except Exception as exc:  # noqa: BLE001 - scoring needs outside feeds; the findings don't
        logger.warning("Contextual risk scoring failed: %s", exc)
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


def _identify(vulns: list[dict], repo_path: str) -> list[dict]:
    """Same file, same package, same defect: recognise them before anything is counted."""
    from engines.triage.advisories import SEVERITY_ORDER, fold_go_stdlib, merge_dependencies

    for vuln in vulns:
        severity = normalize_severity(vuln.get("severity"))
        vuln["severity"] = severity if severity in SEVERITY_ORDER else "medium"
    return fold_go_stdlib(merge_dependencies(normalise_paths(vulns, repo_path)), repo_path)


async def refine(vulns: list[dict], ctx: ScanContext, db: Any) -> Refined:
    if not vulns:
        return Refined(vulnerabilities=[])
    from engines.triage.dev_dependencies import mark_dev_only
    from engines.triage.identity import set_identities
    from engines.triage.merge import merge_same_line
    from engines.triage.secret_tier import grade_secrets
    from engines.triage.test_code import mark_test_code

    path = ctx.repo_path
    vulns, dummies = await _placeholders(_identify(vulns, path), path)
    grade_secrets(vulns, path)
    in_tests = mark_test_code(vulns)
    vulns = _validation_gate(merge_same_line(_filter(vulns)))
    out = Refined(vulnerabilities=vulns)
    vulns, refuted, out.dataflow_counts = await _dataflow(vulns, path)
    set_identities(vulns, path)
    vulns, ignored = _ignore_rules(vulns, path)
    out.suppressed = dummies + refuted + ignored
    if vulns:
        out.review_stats["in_test_code"] = in_tests
        out.review_stats["dev_only"] = await asyncio.to_thread(mark_dev_only, vulns, path)
        out.review_stats["reachability"] = await _reachability(vulns, path)
        out.review_stats["remembered"] = await _remember_decisions(vulns, ctx.repo_id, db)
        out.review_stats["llm"] = await _llm_review(vulns, path, db)
        vulns = await _enrich(vulns, ctx)
        vulns, out.review_findings = _evidence_gate(vulns)
        vulns = await _risk_scores(vulns, ctx.repo_id, db)
    out.vulnerabilities = vulns
    return out
