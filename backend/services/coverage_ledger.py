"""Per-scan Coverage Ledger builder (inspired by Cloudflare security-audit-skill)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from services.wstg import build_wstg_coverage

_MAX_NOTE = 500
_MAX_WARNINGS = 50
_MAX_DETAIL = 200
_AUTH_STATES = ("authenticated", "unauthenticated", "unverified")


def _bounded(detail: Any) -> Any:
    """A stage's list, cut to what a scan document should carry."""
    return detail[:_MAX_DETAIL] if isinstance(detail, list) else detail


def _run_notes(run: dict[str, Any]) -> dict[str, Any]:
    """What the engine said about its own run: without it a reader cannot tell how far to trust a result."""
    notes: dict[str, Any] = {}
    if run.get("reason"):
        notes["reason"] = str(run["reason"])[:_MAX_NOTE]
    if warnings := run.get("warnings"):
        notes["warnings"] = [str(w)[:_MAX_NOTE] for w in warnings[:_MAX_WARNINGS]]
    if run.get("auth_state") in _AUTH_STATES:
        notes["auth_state"] = run["auth_state"]
    return notes

# What a stage did not check, and what it left on the target.
_STAGE_DETAIL = ("inconclusive", "not_run", "tests_errored", "left_out", "test_data_left_at", "crawl", "client_xss")


def build_coverage_ledger(
    *,
    scan_id: str,
    repo_id: str,
    tier: str,
    scanner_runs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    triage_meta: dict[str, Any] | None = None,
    completeness: str | None = None,
) -> dict[str, Any]:
    """Build a machine-readable coverage ledger for a completed or partial scan.

    ``completeness`` lets the caller pass the scan's own verdict (derived by
    ``services.scan_state``), which knows which scanners the profile required;
    without it, any non-completed scanner run marks the ledger PARTIAL.
    """
    executed: list[dict[str, Any]] = []
    failed_or_skipped: list[dict[str, Any]] = []

    for run in scanner_runs:
        status = str(run.get("status", "unknown")).lower()
        entry = {
            "name": run.get("name", "unknown"),
            "status": status,
            "duration_ms": int(run.get("duration_ms", 0) or 0),
            "findings_count": int(run.get("findings_count", 0) or 0),
        }
        if run.get("error"):
            entry["error"] = str(run["error"])
        entry.update(_run_notes(run))
        if run.get("executability"):
            entry["executability"] = run["executability"]
        entry.update({k: _bounded(run[k]) for k in _STAGE_DETAIL if run.get(k)})

        if status in {"completed", "success", "passed"}:
            executed.append(entry)
        else:
            failed_or_skipped.append(entry)

    if completeness not in {"COMPLETE", "PARTIAL"}:
        completeness = "COMPLETE" if not failed_or_skipped else "PARTIAL"

    owasp_categories = sorted(
        {
            str(f["owasp_category"])
            for f in findings
            if f.get("owasp_category")
        }
    )

    gate_summary: dict[str, int] = {"likely_real": 0, "uncertain": 0, "likely_noise": 0}
    adversarial_summary: dict[str, int] = {"verified": 0, "disproved": 0, "needs_validation": 0}

    for f in findings:
        gate_verdict = (f.get("validation_gate") or {}).get("verdict")
        if gate_verdict in gate_summary:
            gate_summary[gate_verdict] += 1

        adv_verdict = (f.get("adversarial_triage") or {}).get("verdict")
        if adv_verdict in adversarial_summary:
            adversarial_summary[adv_verdict] += 1

    wstg_coverage = build_wstg_coverage(findings)

    return {
        "scan_id": scan_id,
        "repo_id": repo_id,
        "tier": tier,
        "generated_at": datetime.now(UTC).isoformat(),
        "scan_completeness": completeness,
        "scanners_executed": executed,
        "scanners_failed_or_skipped": failed_or_skipped,
        "owasp_categories_covered": owasp_categories,
        "wstg_coverage": wstg_coverage,
        "total_findings": len(findings),
        "validation_gate_summary": gate_summary,
        "adversarial_triage_summary": adversarial_summary,
        "triage_meta": triage_meta or {},
    }


# ------------------------------------------------------- route coverage (v2)
# PRD Part II task 2.3. Rows keyed by (repo_id, method, template), persisted
# across scans in ``coverage_routes`` (index: repo_id, method, template).
# Built from requests the guarded transport actually sent
# (``engines.api_testing.ledger``), never from a test's own claims.

ROUTE_COLLECTION = "coverage_routes"
_PARAM = re.compile(r"\{[^}]+\}")


def _norm(template: str) -> str:
    """Parameter names differ across sources (``{userId}`` vs ``{id}``); compare shapes."""
    return _PARAM.sub("{id}", template.rstrip("/") or "/")


async def persist_route_coverage(db: Any, repo_id: str, scan_id: str, rows: list[dict[str, Any]]) -> int:
    """Merge one scan's ledger rows into the repository's cumulative coverage."""
    for row in rows:
        key = {"repo_id": repo_id, "method": row["method"], "template": row["template"]}
        existing = await db[ROUTE_COLLECTION].find_one(key, {"_id": 0}) or {}
        merged = {
            **key,
            "attack_classes": sorted(set(existing.get("attack_classes", [])) | set(row["attack_classes"])),
            "identities": sorted(set(existing.get("identities", [])) | set(row["identities"])),
            "requests": int(existing.get("requests", 0)) + int(row["requests"]),
            "last_tested": row["last_tested"],
            "last_scan_id": scan_id,
        }
        await db[ROUTE_COLLECTION].update_one(key, {"$set": merged}, upsert=True)
    return len(rows)


async def route_coverage_report(
    db: Any,
    repo_id: str,
    known_routes: list[tuple[str, str]],
    *,
    attack_classes: tuple[str, ...],
    least_tested_n: int = 20,
) -> dict[str, Any]:
    """"Not tested", "least tested" and "classes never tried" for the report and the next run.

    ``known_routes`` is every (method, template) the scan knows about from the
    spec, source routes and harvested JS; a method of ``ANY`` matches any row.
    """
    rows = await db[ROUTE_COLLECTION].find({"repo_id": repo_id}, {"_id": 0}).to_list(10_000)
    by_template: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_template.setdefault(_norm(row["template"]), []).append(row)

    def tested(method: str, template: str) -> list[dict[str, Any]]:
        return [r for r in by_template.get(_norm(template), []) if method in ("ANY", r["method"])]

    not_tested = sorted({f"{m} {t}" for m, t in known_routes if not tested(m, t)})
    tried = {c for r in rows for c in r.get("attack_classes", [])}
    least = sorted(rows, key=lambda r: (len(r.get("attack_classes", [])), r.get("requests", 0)))
    return {
        "known_routes": len(set(known_routes)),
        "tested_routes": len(rows),
        "not_tested": not_tested,
        "least_tested": [
            {"route": f"{r['method']} {r['template']}", "attack_classes": r.get("attack_classes", []),
             "classes_never_tried": sorted(set(attack_classes) - set(r.get("attack_classes", [])))}
            for r in least[:least_tested_n]
        ],
        "classes_never_tried": sorted(set(attack_classes) - tried),
    }
