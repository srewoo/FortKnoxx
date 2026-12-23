"""Deterministic release gate (SIE spec §9.4, §14.3, ADR-005 "AI is advisory").

One server-side verdict used by the REST API, the MCP ``policy_check`` tool
and CI. Inputs are stored facts only — scan status, severities, triage
status, KEV flags — never an LLM opinion.

Fails when:
  * the scan is not COMPLETED (PARTIAL / FAILED / TIMED_OUT / still running);
  * any non-exempt finding has a fail-on severity;
  * any non-exempt finding is a CISA KEV entry, whatever its severity;
  * access widened against the approved access-matrix baseline.
Exempt = false positive, resolved, or an *unexpired* accepted risk.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from services.finding_triage import effective_status, is_gate_exempt
from services.scan_state import ScanState, normalize_status

DEFAULT_POLICY: dict[str, Any] = {
    "fail_on_severities": ["critical", "high"],
    "require_complete_scan": True,
    "fail_on_kev": True,
    "fail_on_access_widening": True,
    "allow_ai_suppression": False,
}


def _severity(finding: Mapping[str, Any]) -> str:
    value = finding.get("severity")
    if isinstance(value, list):
        value = value[0] if value else ""
    return str(value or "").lower()


def evaluate_gate(
    scan: Mapping[str, Any],
    findings: Iterable[Mapping[str, Any]],
    policy: Mapping[str, Any] | None = None,
    now: datetime | None = None,
    access: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``access`` is services.access_matrix.access_changes(); None = no approved baseline."""
    policy = {**DEFAULT_POLICY, **(policy or {})}
    now = now or datetime.now(UTC)
    fail_on = {s.lower() for s in policy["fail_on_severities"]}
    state = normalize_status(scan.get("status"))
    reasons: list[str] = []

    if policy["require_complete_scan"] and state != ScanState.COMPLETED:
        detail = ", ".join(f"{r.get('scanner')}:{r.get('reason')}" for r in scan.get("status_reasons") or [])
        reasons.append(f"Scan status is {state.value}" + (f" ({detail})" if detail else ""))

    breaches: list[dict[str, Any]] = []
    exempt = 0
    for f in findings:
        if is_gate_exempt(f, now):
            exempt += 1
            continue
        kev = bool(f.get("kev")) and policy["fail_on_kev"]
        if _severity(f) in fail_on or kev:
            breaches.append(
                {
                    "id": f.get("id"),
                    "title": f.get("title"),
                    "severity": _severity(f),
                    "file_path": f.get("file_path"),
                    "line_start": f.get("line_start"),
                    "kev": bool(f.get("kev")),
                    "triage_status": effective_status(f, now).value,
                }
            )
    if breaches:
        kev_count = sum(1 for b in breaches if b["kev"])
        reasons.append(
            f"{len(breaches)} finding(s) breach policy (fail_on={sorted(fail_on)}"
            + (f", {kev_count} known-exploited" if kev_count else "")
            + ")"
        )

    widened = [*access["widened"], *access["new_outsider_access"]] if access else []
    if widened and policy["fail_on_access_widening"]:
        shown = "; ".join(f"{c['endpoint']} now allows {c['role']}" for c in widened[:10])
        commit = f" at commit {access['commit_sha']}" if access and access.get("commit_sha") else ""
        reasons.append(f"Access widened against the approved baseline{commit}: {shown}")

    return {
        "access_changes": dict(access) if access else None,
        "scan_id": scan.get("id"),
        "passed": not reasons,
        "scan_status": state.value,
        "scan_completeness": "COMPLETE" if state == ScanState.COMPLETED else "PARTIAL",
        "reasons": reasons,
        "breach_count": len(breaches),
        "breaches": breaches[:200],
        "exempted_count": exempt,
        "policy": policy,
        "evaluated_at": now.isoformat(),
    }
