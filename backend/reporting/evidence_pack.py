"""The audit evidence ZIP: what was scanned, what ran, how it ended and what it found.

It states no compliance with any framework: nothing in FortKnoxx assesses one,
and an auditor would read a control label as a result.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import zipfile
from collections import Counter
from typing import Any

from engines.triage.evidence_gate import NEEDS_REVIEW
from services.finding_triage import GATE_EXEMPT, effective_status
from services.scan_state import ScanState, is_terminal, normalize_status

NOT_ASSESSED = (
    "This pack records scan activity and findings. It does not assess compliance with "
    "SOC 2, PCI DSS or any other framework, and it claims no control."
)


_FINISHED = frozenset({"completed", "success", "passed"})


class NoEvidence(ValueError):
    """The scan has nothing that could be handed to an auditor."""


def refuse_without_results(scan: dict[str, Any]) -> None:
    state = normalize_status(scan.get("status"))
    if not is_terminal(scan.get("status")):
        raise NoEvidence("The scan is still running. Export the pack when it has finished.")
    if state not in (ScanState.COMPLETED, ScanState.PARTIAL):
        why = scan.get("error_message") or "no reason was recorded"
        raise NoEvidence(f"This scan ended as {state.value}, so it is not evidence of anything: {why}")


def scanner_runs(scan: dict[str, Any]) -> list[dict[str, Any]]:
    """What ran. Live, DAST and agent scans record it only in their coverage ledger."""
    if runs := scan.get("scanner_runs"):
        return runs
    ledger = scan.get("coverage_ledger") or {}
    return [*(ledger.get("scanners_executed") or []), *(ledger.get("scanners_failed_or_skipped") or [])]


def _unfinished(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in runs if r.get("status") not in _FINISHED]


def is_complete(scan: dict[str, Any]) -> bool:
    """Completed, and there is a record that everything listed ran to the end."""
    runs = scanner_runs(scan)
    ledger = scan.get("coverage_ledger") or {}
    return (
        normalize_status(scan.get("status")) == ScanState.COMPLETED
        and ledger.get("scan_completeness", "COMPLETE") == "COMPLETE"
        and bool(runs)
        and not _unfinished(runs)
    )


def _totals(findings: list[dict[str, Any]]) -> dict[str, int]:
    totals: Counter[str] = Counter(findings=len(findings), open=0, open_critical=0, open_high=0)
    totals.update(needs_review=0, false_positive=0, resolved=0, accepted_risk=0)
    for finding in findings:
        status = effective_status(finding)
        if status in GATE_EXEMPT:
            totals[status.value] += 1
        elif finding.get("triage_tier") == NEEDS_REVIEW:
            totals["needs_review"] += 1
        else:
            totals["open"] += 1
            if finding.get("severity") in ("critical", "high"):
                totals[f"open_{finding['severity']}"] += 1
    return dict(totals)


def _manifest(repo: dict, scan: dict, findings: list[dict]) -> dict[str, Any]:
    keys = [
        "id", "status", "status_reasons", "error_message", "started_at", "completed_at",
        "commit_sha", "scan_type", "profile", "tier", "tier_reason",
    ]  # fmt: skip
    return {
        "format_version": 2,
        "generated_at": dt.datetime.now(dt.UTC).isoformat(),
        "complete": is_complete(scan),
        "repository": {k: repo.get(k) for k in ("id", "name", "url", "branch")},
        "scan": {k: scan.get(k) for k in keys},
        "totals": _totals(findings),
        "owasp_top10_counts": dict(Counter(str(f.get("owasp_category") or "none") for f in findings)),
        "compliance": {"assessed": False, "statement": NOT_ASSESSED},
    }


def _health(scan: dict[str, Any]) -> dict[str, Any]:
    return {
        "scan_status": scan.get("status"),
        "recorded": bool(scanner_runs(scan)),
        "scanner_runs": scanner_runs(scan),
        "status_reasons": scan.get("status_reasons") or [],
        "warnings": scan.get("warnings") or [],
        "coverage_ledger": scan.get("coverage_ledger"),
    }


def _line(text: object) -> str:
    """One line of plain text: repository names and errors must not add headings."""
    return " ".join(str(text).split())


def _summary(manifest: dict[str, Any], health: dict[str, Any]) -> str:
    repo, scan, totals = manifest["repository"], manifest["scan"], manifest["totals"]
    out = [f"# Evidence pack: {_line(repo.get('name') or repo.get('id'))}", ""]
    if not manifest["complete"]:
        out += ["**INCOMPLETE: not every check ran to the end. This is not a clean result.**", ""]
    out += [
        f"Generated: {manifest['generated_at']}",
        f"Scan: {_line(scan.get('id'))}, ended as **{_line(scan.get('status'))}**",
        f"Scan window: {_line(scan.get('started_at'))} to {_line(scan.get('completed_at'))}",
        "",
        "## What ran",
    ]
    out += [
        f"- {_line(r.get('name'))}: {_line(r.get('status'))}"
        + (f" ({_line(r['error'])})" if r.get("error") else "")
        for r in health["scanner_runs"]
    ] or ["- No scanner runs were recorded for this scan."]
    problems = [f"{r.get('scanner')}: {r.get('reason')}" for r in health["status_reasons"]]
    problems += [
        f"{r.get('name')}: {r.get('status')}" + (f" ({r['error']})" if r.get("error") else "")
        for r in _unfinished(health["scanner_runs"])
    ]
    if problems := problems + list(health["warnings"]):
        out += ["", "## Gaps", *(f"- {_line(p)}" for p in problems)]
    out += ["", "## Findings", *(f"- {k.replace('_', ' ')}: {v}" for k, v in totals.items())]
    out += ["", "## Compliance", NOT_ASSESSED]
    return "\n".join(out) + "\n"


def build_pack(repo: dict, scan: dict, findings: list[dict]) -> bytes:
    manifest, health = _manifest(repo, scan, findings), _health(scan)
    files = {
        "manifest.json": json.dumps(manifest, indent=2, default=str),
        "findings.json": json.dumps(findings, indent=2, default=str),
        "summary.md": _summary(manifest, health),
        "scanner_health.json": json.dumps(health, indent=2, default=str),
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()
