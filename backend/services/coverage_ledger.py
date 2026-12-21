"""Per-scan Coverage Ledger builder (inspired by Cloudflare security-audit-skill)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from services.wstg import build_wstg_coverage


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
