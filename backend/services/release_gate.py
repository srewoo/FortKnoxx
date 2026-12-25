"""Deterministic release gate (SIE spec §9.4, §14.3, ADR-005 "AI is advisory").

One server-side verdict used by the REST API, the MCP ``policy_check`` tool
and CI. Inputs are stored facts only — scan status, severities, triage
status, KEV flags — never an LLM opinion.

Fails when:
  * the scan is not COMPLETED (PARTIAL / FAILED / TIMED_OUT / still running);
  * any non-exempt finding has a fail-on severity;
  * any non-exempt finding is a CISA KEV entry, whatever its severity;
  * access widened against the approved access-matrix baseline.
Exempt = false positive, resolved, or an *unexpired* accepted risk. A dismissal
still waiting for its reviewer is not exempt.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from engines.triage.evidence_gate import NEEDS_REVIEW
from services.finding_triage import effective_status, is_gate_exempt, pending_dismissal
from services.scan_state import ScanState, coverage_gaps, normalize_status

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


def _why(reason: Mapping[str, Any]) -> str:
    if reason.get("detail"):  # e.g. "trivy did not run: disabled in settings"
        return f"{reason.get('scanner')} did not run: {str(reason['detail']).lower()}"
    return f"{reason.get('scanner')}:{reason.get('reason')}"


def _breaches(finding: Mapping[str, Any], policy: Mapping[str, Any]) -> bool:
    """``policy`` is complete. Severity or known exploitation, whatever the triage status."""
    if finding.get("kev") and policy["fail_on_kev"]:
        return True
    return _severity(finding) in {s.lower() for s in policy["fail_on_severities"]}


def would_fail_gate(finding: Mapping[str, Any], policy: Mapping[str, Any] | None = None) -> bool:
    """Would the gate fail on this finding if nobody had dismissed it?

    A lead still in "needs review" is left out of the gate, unless only an LLM
    put it there.
    """
    if finding.get("triage_tier") == NEEDS_REVIEW and finding.get("review_source") != "llm":
        return False
    return _breaches(finding, {**DEFAULT_POLICY, **(policy or {})})


def _open_breaches(
    findings: Iterable[Mapping[str, Any]], policy: Mapping[str, Any], now: datetime
) -> tuple[list[dict[str, Any]], int]:
    """The findings that fail the gate, and how many were exempt."""
    breaches: list[dict[str, Any]] = []
    exempt = 0
    for f in findings:
        if is_gate_exempt(f, now):
            exempt += 1
            continue
        if _breaches(f, policy):
            breaches.append(
                {
                    "id": f.get("id"),
                    "title": f.get("title"),
                    "severity": _severity(f),
                    "file_path": f.get("file_path"),
                    "line_start": f.get("line_start"),
                    "kev": bool(f.get("kev")),
                    "triage_status": effective_status(f, now).value,
                    "dismissal_pending": pending_dismissal(f) is not None,
                }
            )
    return breaches, exempt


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
        failed = coverage_gaps(scan)
        detail = ", ".join(_why(r) for r in failed)
        reasons.append(f"Scan status is {state.value}" + (f" ({detail})" if detail else ""))

    breaches, exempt = _open_breaches(findings, policy, now)
    if breaches:
        kev_count = sum(1 for b in breaches if b["kev"])
        waiting = sum(1 for b in breaches if b["dismissal_pending"])
        notes = [f"{kev_count} known-exploited"] if kev_count else []
        notes += [f"{waiting} with a dismissal waiting for review"] if waiting else []
        many = len(breaches) != 1
        reasons.append(
            f"{len(breaches)} finding{'s' if many else ''} at {' or '.join(sorted(fail_on))} severity"
            f" block{'' if many else 's'} this gate" + (f" ({', '.join(notes)})" if notes else "")
        )

    widened = [*access["widened"], *access["new_outsider_access"]] if access else []
    if widened and policy["fail_on_access_widening"]:
        shown = "; ".join(f"{c['endpoint']} now allows {c['role']}" for c in widened[:10])
        commit = f" at commit {access['commit_sha']}" if access and access.get("commit_sha") else ""
        reasons.append(f"Access widened against the approved baseline{commit}: {shown}")
    blocked = bool(breaches) or bool(widened and policy["fail_on_access_widening"])

    return {
        "access_changes": dict(access) if access else None,
        "scan_id": scan.get("id"),
        "passed": not reasons,
        # "undecided": nothing found that fails the gate, but the scan did not finish.
        "outcome": "failed" if blocked else ("undecided" if reasons else "passed"),
        "scan_status": state.value,
        "scan_completeness": "COMPLETE" if state == ScanState.COMPLETED else "PARTIAL",
        "reasons": reasons,
        "breach_count": len(breaches),
        "breaches": breaches[:200],
        "exempted_count": exempt,
        "policy": policy,
        "evaluated_at": now.isoformat(),
    }
