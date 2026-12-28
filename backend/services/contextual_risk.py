"""Six-factor contextual risk score (SIE spec §9.4).

    R = Σ wᵢ·sᵢ   (each sᵢ in 0–100, weights sum to 1)

    technical severity 25% | exploitability 20% | exposure 15%
    data sensitivity   15% | business criticality 15% | evidence confidence 10%

CVSS, EPSS, KEV and reachability are kept as separate source fields in
``risk_factors``. Policy override: a CISA Known-Exploited vulnerability is
floored at 90 whatever the other factors say. Deterministic — no LLM.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import httpx

from services.epss import epss_for_cve as _epss_for_cve

logger = logging.getLogger(__name__)

WEIGHTS: dict[str, float] = {
    "technical_severity": 0.25,
    "exploitability": 0.20,
    "exposure": 0.15,
    "data_sensitivity": 0.15,
    "business_criticality": 0.15,
    "evidence_confidence": 0.10,
}
KEV_FLOOR = 90

_SEVERITY = {"critical": 100, "high": 75, "medium": 50, "low": 25, "info": 5}
_EXPOSURE = {"internet_facing": 100, "partner": 70, "internal": 40, "isolated": 10}
_DATA = {"regulated": 100, "confidential": 75, "internal": 50, "public": 20}
_CRITICALITY = {"critical": 100, "high": 75, "medium": 50, "low": 25}
_CONFIDENCE = {"high": 80, "medium": 60, "low": 30}

RISK_CONTEXT_VALUES = {
    "exposure": tuple(_EXPOSURE),
    "data_sensitivity": tuple(_DATA),
    "asset_criticality": tuple(_CRITICALITY),
}

KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_KEV_TTL_SECONDS = 24 * 3600
# EPSS is one request per CVE; a slow feed must not use up the caller's whole time.
_EPSS_DEADLINE_SECONDS = 30.0
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def cve_of(finding: Mapping[str, Any]) -> str | None:
    raw = str(finding.get("cve_id") or finding.get("cve") or "").strip().upper()
    return raw if _CVE_RE.match(raw) else None


async def load_kev_catalog(db: Any = None, client: httpx.AsyncClient | None = None) -> frozenset[str]:
    """CISA KEV CVE ids, cached 24h in Mongo. Empty set on failure (logged)."""
    now = datetime.now(UTC)
    if db is not None:
        try:
            cached = await db.kev_cache.find_one({"id": "catalog"}, {"_id": 0})
            fetched = cached and datetime.fromisoformat(cached["fetched_at"])
            if fetched and (now - fetched).total_seconds() < _KEV_TTL_SECONDS:
                return frozenset(cached.get("cves", []))
        except Exception:  # noqa: BLE001 - cache miss path
            logger.warning("KEV cache read failed", exc_info=True)
    own = client is None
    client = client or httpx.AsyncClient(timeout=10.0)
    try:
        resp = await client.get(KEV_FEED)
        resp.raise_for_status()
        cves = frozenset(
            str(v.get("cveID", "")).upper() for v in resp.json().get("vulnerabilities", []) if v.get("cveID")
        )
    except Exception:  # noqa: BLE001 - scoring must not depend on CISA uptime
        logger.warning("KEV feed unavailable; KEV factor treated as unknown", exc_info=True)
        return frozenset()
    finally:
        if own:
            await client.aclose()
    if db is not None:
        await db.kev_cache.update_one(
            {"id": "catalog"},
            {"$set": {"id": "catalog", "cves": sorted(cves), "fetched_at": now.isoformat()}},
            upsert=True,
        )
    return cves


def _severity_score(finding: Mapping[str, Any]) -> int:
    value = finding.get("severity")
    if isinstance(value, list):
        value = value[0] if value else ""
    return _SEVERITY.get(str(value or "medium").lower(), 50)


def _confidence_score(finding: Mapping[str, Any]) -> int:
    if finding.get("runtime_verified") or (finding.get("adversarial_triage") or {}).get("verdict") == "verified":
        return 100
    if len(finding.get("sources") or []) >= 2:
        return 80  # independently reported by two scanners
    if finding.get("triage_tier") == "needs_review":
        return 30
    return _CONFIDENCE.get(str(finding.get("confidence") or "").lower(), 60)


def score_with_context(
    finding: Mapping[str, Any],
    context: Mapping[str, Any],
    *,
    epss: float | None,
    kev: bool,
) -> tuple[int, dict[str, Any]]:
    """Pure scoring function: returns ``(risk_score, risk_factors)``."""
    reachable = finding.get("reachable")
    imports = (finding.get("reachability") or {}).get("status")  # ADR-033: ordering only, never a verdict
    reach_score = {True: 70, False: 10}.get(reachable, {"reachable": 55, "not_found": 30}.get(imports, 40))
    exploitability = (
        100 if kev else max(reach_score, round((epss or 0.0) * 100), 90 if finding.get("runtime_verified") else 0)
    )
    exposure = _EXPOSURE.get(str(context.get("exposure") or "internal"), 40)
    if finding.get("url"):
        exposure = max(exposure, 70)  # found over the network by DAST
    factors = {
        "technical_severity": _severity_score(finding),
        "exploitability": exploitability,
        "exposure": exposure,
        "data_sensitivity": _DATA.get(str(context.get("data_sensitivity") or "internal"), 50),
        "business_criticality": _CRITICALITY.get(str(context.get("asset_criticality") or "medium"), 50),
        "evidence_confidence": _confidence_score(finding),
    }
    score = round(sum(WEIGHTS[k] * v for k, v in factors.items()))
    overrides: list[str] = []
    if kev and score < KEV_FLOOR:
        score = KEV_FLOOR
        overrides.append("cisa_kev_floor")
    return max(0, min(100, score)), {
        "factors": factors,
        "weights": WEIGHTS,
        "overrides": overrides,
        "sources": {
            "cvss": finding.get("cvss_score"),
            "epss": epss,
            "kev": kev,
            "reachable": reachable,
            "imports": imports,
            "cve_id": cve_of(finding),
        },
    }


async def _epss_scores(cves: list[str], db: Any) -> dict[str, float]:
    """Every score that arrives before the deadline; the others stay unknown."""
    if not cves:
        return {}
    sem = asyncio.Semaphore(8)  # bounded fan-out to the EPSS API
    async with httpx.AsyncClient(timeout=5.0) as client:

        async def _one(cve: str) -> float:
            async with sem:
                return await _epss_for_cve(cve, db=db, client=client)

        tasks = {cve: asyncio.create_task(_one(cve)) for cve in cves}
        try:
            done, late = await asyncio.wait(tasks.values(), timeout=_EPSS_DEADLINE_SECONDS)
        finally:
            for task in tasks.values():
                task.cancel()  # no-op for finished ones
        await asyncio.gather(*late, return_exceptions=True)
    failed = [error for task in done if (error := task.exception())]
    if late or failed:
        logger.warning(
            "EPSS unknown for %d of %d CVEs (%s)", len(late) + len(failed), len(cves), failed[:1] or "too slow"
        )
    return {cve: task.result() for cve, task in tasks.items() if task in done and not task.exception()}


def _score(
    findings: list[dict[str, Any]],
    context: Mapping[str, Any],
    kev_catalog: frozenset[str],
    epss: Mapping[str, float],
) -> None:
    for f in findings:
        cve = cve_of(f)
        f["kev"] = bool(cve and cve in kev_catalog)
        f["risk_score"], f["risk_factors"] = score_with_context(
            f, context, epss=epss.get(cve) if cve else None, kev=f["kev"]
        )


async def prioritize(
    findings: list[dict[str, Any]],
    context: Mapping[str, Any],
    *,
    db: Any = None,
    kev_catalog: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """Score every finding in place and return them highest-risk first."""
    kev_catalog = kev_catalog if kev_catalog is not None else await load_kev_catalog(db)
    # Known exploitation is tagged before asking EPSS: the gate reads it, even if the caller gives up.
    _score(findings, context, kev_catalog, {})
    cves = sorted({c for c in (cve_of(f) for f in findings) if c})
    _score(findings, context, kev_catalog, await _epss_scores(cves, db))
    return sorted(findings, key=lambda f: f["risk_score"], reverse=True)
