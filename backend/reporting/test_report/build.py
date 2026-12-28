"""Assemble the report document from what a scan stored. Nothing here is written by a model.

A fact the scan did not store is carried as ``None`` and printed as "not
recorded". It is never taken from the repository's settings of today.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from reporting.test_report import limitations as lim
from reporting.test_report.coverage import build_coverage
from reporting.test_report.findings import build_findings, cut, dismissed_row
from reporting.test_report.model import (
    TITLES,
    Check,
    Engagement,
    Header,
    Method,
    ReportDocument,
    Residue,
    Summary,
)
from services.live_result import run_fields
from utils.redact_text import redact, redact_tree

MAX_DISMISSED = 200
_DISMISSED = ("false_positive", "accepted_risk", "wont_fix")


def kind_of(scan: Mapping[str, Any]) -> str:
    scan_type = scan.get("scan_type")
    if scan_type == "pentest":
        return "agent"
    return "repository" if not scan_type else "live"


def _runs(scan: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    ledger = scan.get("coverage_ledger")
    if not isinstance(ledger, Mapping):
        return []
    rows = [*(ledger.get("scanners_executed") or []), *(ledger.get("scanners_failed_or_skipped") or [])]
    return [row for row in rows if isinstance(row, Mapping)]


def _engagement(scan: Mapping[str, Any], objective: str | None, contact: str | None) -> Engagement:
    stored = scan.get("engagement")
    common: dict[str, Any] = {
        "started_at": cut(scan.get("started_at"), 40) or None,
        "completed_at": cut(scan.get("completed_at"), 40) or None,
        "objective": redact(objective) if objective else None,
        "contact": redact(contact) if contact else None,
    }
    if not isinstance(stored, Mapping):
        return Engagement(recorded=False, **common)
    safe = redact_tree(dict(stored))
    return Engagement(
        recorded=True,
        requested_by=safe.get("requested_by"),
        requested_at=safe.get("requested_at"),
        target=safe.get("target"),
        control_proof=safe.get("control_proof"),
        approvals=safe.get("approvals"),
        identities=_identities(safe.get("identities"), scan),
        scope=safe.get("scope"),
        options=safe.get("options"),
        **common,
    )


def _identities(stored: Any, scan: Mapping[str, Any]) -> list[dict[str, Any]] | None:
    """The test users named at the start, with what the run later found out about each sign-in."""
    if not isinstance(stored, list):
        return None
    seen = {str(i.get("name")): i for i in ((scan.get("access_suite") or {}).get("identities") or [])
            if isinstance(i, Mapping)}  # fmt: skip
    out = []
    for identity in stored:
        row = dict(identity) if isinstance(identity, Mapping) else {"name": str(identity)}
        found = seen.get(str(row.get("name")))
        if found:
            row["login_verified"] = cut(found.get("login_state"), 40) or "unknown"
        out.append(row)
    return out


def _residue(kind: str, scan: Mapping[str, Any]) -> list[Residue] | None:
    if kind == "repository":
        return []
    access, agent = scan.get("access_suite"), scan.get("pentest")
    if not isinstance(access, Mapping) and not isinstance(agent, Mapping):
        return None
    out: list[Residue] = []
    if isinstance(access, Mapping):
        for item in access.get("test_data_left_at") or []:
            if isinstance(item, Mapping):
                where = redact(cut(f"{item.get('method') or ''} {item.get('url') or ''}".strip(), 500))
                out.append(Residue(what=cut(item.get("reason") or "test data not removed", 300), where=where,
                                   state="left"))  # fmt: skip
        for where in access.get("canary_survivors") or []:
            out.append(Residue(what="a marked test object is still there", where=redact(cut(where, 500)),
                               state="left"))  # fmt: skip
        for where in access.get("canary_unchecked") or []:
            out.append(Residue(what="a marked test object could not be checked for removal",
                               where=redact(cut(where, 500)), state="unknown"))  # fmt: skip
    if isinstance(agent, Mapping):
        for where in (agent.get("coverage") or {}).get("data_may_be_left_at") or []:
            out.append(Residue(what="the agent's test may have left data", where=redact(cut(where, 500)),
                               state="unknown"))  # fmt: skip
    return out[:500]


def _method(kind: str, scan: Mapping[str, Any], runs: list[Mapping[str, Any]]) -> Method:
    checks = [
        Check(name=cut(r.get("name"), 80), status=cut(r.get("status"), 40),
              detail=redact(cut(r.get("error") or r.get("reason"), 500)) or None,
              findings=r.get("findings_count") if isinstance(r.get("findings_count"), int) else None)
        for r in runs
    ]  # fmt: skip
    model = None
    if kind == "agent":
        request, record = scan.get("pentest_request") or {}, scan.get("pentest") or {}
        model = {"provider": cut(request.get("provider"), 40) or None, "budget": request.get("budget"),
                 "stop_reason": cut(record.get("stop_reason"), 80) or None,
                 "finished_by_agent": record.get("finished_by_agent")}  # fmt: skip
    return Method(checks=checks, proof_protocol=lim.PROTOCOL, model=model, accuracy=lim.ACCURACY)


def build_document(
    scan: Mapping[str, Any], repo: Mapping[str, Any], rows: list[dict[str, Any]], *,
    report_id: str, version: int, generated_by: str, hidden_total: int | None,
    evidence: str = "full", objective: str | None = None, contact: str | None = None,
    supersedes: int | None = None,
) -> ReportDocument:  # fmt: skip
    kind, minimal = kind_of(scan), evidence == "minimal"
    open_rows = [r for r in rows if r.get("triage_status") not in _DISMISSED]
    closed = [r for r in rows if r.get("triage_status") in _DISMISSED]
    findings, without_evidence = build_findings(open_rows, kind, minimal=minimal)
    served = run_fields(dict(scan)) if kind != "repository" else {}
    runs = _runs(scan)
    areas = build_coverage(kind, runs, findings, access=scan.get("access_suite"),
                           injection=served.get("injection"), agent=scan.get("pentest"))  # fmt: skip
    engagement = _engagement(scan, objective, contact)
    status = str(scan.get("status") or "unknown")
    summary = Summary(
        scan_status=status,
        scan_status_reason=redact(cut(scan.get("error_message"), 500)) or None,
        incomplete=status != "completed",
        by_class=dict(Counter(f.finding_class for f in findings)),
        by_severity=dict(Counter(f.severity for f in findings)),
        areas_by_status=dict(Counter(a.status for a in areas)),
        findings_total=len(findings),
        findings_with_evidence=len(findings) - without_evidence,
    )
    return ReportDocument(
        header=Header(report_id=report_id, version=version, supersedes=supersedes, scan_id=str(scan.get("id")),
                      repo_name=cut(repo.get("name") or repo.get("id"), 200), kind=kind,  # type: ignore[arg-type]
                      title=TITLES[kind], status="draft", generated_at=datetime.now(UTC).isoformat(),
                      generated_by=generated_by),
        summary=summary,
        engagement=engagement,
        method=_method(kind, scan, runs),
        coverage=areas,
        findings=findings,
        findings_without_evidence=without_evidence,
        dismissed=[dismissed_row(r) for r in closed[:MAX_DISMISSED]],
        dismissed_total=len(closed),
        residue=_residue(kind, scan),
        limitations=lim.limitations(dict(scan), areas, findings, engagement_recorded=engagement.recorded,
                                    without_evidence=without_evidence, hidden=hidden_total, minimal=minimal),
        disclaimer=lim.DISCLAIMER,
    )  # fmt: skip
