"""
Triage pipeline orchestrator.

Single entry point used by server.py — runs fingerprint → dedup → ignore →
LLM triage in order, returning the cleaned finding list plus a metadata
dict for the report.
"""

from __future__ import annotations

import logging
from typing import Any

from .adversarial_verifier import adversarial_verify_findings
from .cwe_map import canonical_cwe_family
from .dedup import deduplicate
from .ignore import apply_ignore_rules
from .llm_evidence import enforce_llm_evidence
from .llm_triage import triage_findings

logger = logging.getLogger(__name__)


def _annotate_cwe_family(findings: list[dict]) -> None:
    for f in findings:
        cwe = f.get("cwe") or f.get("cwe_id")
        f.setdefault("cwe_family", canonical_cwe_family(str(cwe) if cwe else None))


def _calls_made(findings: list[dict]) -> int:
    """Model calls of both passes; cached answers and ones never asked for cost nothing."""
    return sum(
        1
        for f in findings
        for stage in ("triage", "adversarial_triage")
        if (f.get(stage) or {}).get("cached") is False
        and f[stage].get("reason") != "adversarial verifier unavailable"
    )


async def run_triage(
    findings: list[dict],
    *,
    repo_path: str,
    db=None,
    orchestrator=None,
    llm_provider: str = "anthropic",
    llm_model: str | None = None,
    enable_llm: bool = True,
    dedupe: bool = True,
) -> tuple[list[dict], dict[str, Any]]:
    """Apply the full triage pipeline.

    Returns ``(findings, meta)``.  ``meta`` carries:
      original_count, deduped_count, suppressed_count, expired_rules,
      llm_calls, llm_cache_hits.
    """
    original_count = len(findings)
    evidence_downgrades = 0

    # 1. fingerprint + cwe_family + dedup
    deduped = deduplicate(findings, repo_path=repo_path) if dedupe else findings
    _annotate_cwe_family(deduped)

    # 2. .fortknoxx/ignore.yml
    kept, ignore_meta = apply_ignore_rules(deduped, repo_path)

    # 3. LLM triage (cached)
    if enable_llm and orchestrator is not None:
        kept = await triage_findings(
            kept,
            db=db,
            orchestrator=orchestrator,
            provider=llm_provider,
            model=llm_model,
        )
        # 3b. A true_positive must cite code that exists; checked before it
        # selects candidates for the adversarial pass.
        evidence_downgrades = enforce_llm_evidence(kept, repo_path)
        # 4. Cloudflare Separation Rule: adversarial disproof pass (cached)
        kept = await adversarial_verify_findings(
            kept,
            db=db,
            orchestrator=orchestrator,
            provider=llm_provider,
            model=llm_model,
        )
        evidence_downgrades += enforce_llm_evidence(kept, repo_path)

    cache_hits = sum(1 for f in kept if (f.get("triage") or {}).get("cached"))
    llm_calls = _calls_made(kept)
    adv_verified = sum(
        1 for f in kept if (f.get("adversarial_triage") or {}).get("verdict") == "verified"
    )
    adv_disproved = sum(
        1 for f in kept if (f.get("adversarial_triage") or {}).get("verdict") == "disproved"
    )

    meta = {
        "original_count": original_count,
        "deduped_count": len(deduped),
        "kept_count": len(kept),
        "suppressed_count": len(ignore_meta["suppressed"]),
        "expired_rules": len(ignore_meta["expired_rules"]),
        "llm_calls": llm_calls,
        "llm_cache_hits": cache_hits,
        "adversarial_verified": adv_verified,
        "adversarial_disproved": adv_disproved,
        "llm_evidence_downgraded": evidence_downgrades,
    }
    logger.info("Triage complete: %s", meta)
    return kept, meta
