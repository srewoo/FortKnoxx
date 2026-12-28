"""Turn stored findings into report findings: a class decided by the evidence, never by a label."""

from __future__ import annotations

import re
from typing import Any

from reporting.test_report.model import Dismissed, Exchange, ReportFinding
from utils.redact_text import redact, redact_headers

MAX_WITH_EVIDENCE = 300
_MAX_TEXT = 4000
_MAX_BODY = 2000
_TAGS = re.compile(r"<[^>]{0,200}>")
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_CLASS_ORDER = ("proven", "observed", "tool_reported", "static", "needs_review")
_TOOLS = ("zap", "schemathesis", "nuclei", "data exposure")
_SECRET_SCANNERS = ("gitleaks", "trufflehog", "secret")

PROOF_METHODS = {
    "proven": "baseline, negative control, repeated attack",
    "observed": "effect observed; no negative control was recorded",
    "tool_reported": "reported by a tool; not independently verified",
    "needs_review": "not proven; a person has to decide",
}


def cut(text: Any, limit: int = _MAX_TEXT) -> str:
    """Text shortened visibly: a reader must be able to tell that something is missing."""
    value = "" if text is None else str(text)
    return value if len(value) <= limit else f"{value[:limit]} [cut: {len(value) - limit} characters]"


def plain(text: Any) -> str:
    """Tool-supplied text as plain words: tags removed, then redacted."""
    return redact(cut(_TAGS.sub(" ", str(text or "")).strip()))


def _chain(finding: dict[str, Any]) -> list[dict[str, Any]]:
    chain = (finding.get("evidence_bundle") or {}).get("chain")
    return [step for step in chain if isinstance(step, dict)] if isinstance(chain, list) else []


def _labels(chain: list[dict[str, Any]]) -> set[str]:
    return {str(step.get("label") or "").split(":")[0].split("_")[0] for step in chain}


def classify(finding: dict[str, Any], kind: str) -> str:
    """``proven`` needs a control and an attack exchange; a confirmed label alone is not enough."""
    if kind == "repository":
        return "static"
    chain = _chain(finding)
    confirmed = finding.get("proof_outcome") == "confirmed"
    if finding.get("triage_tier") == "needs_review" or (confirmed and not chain):
        return "needs_review"
    if confirmed:
        return "proven" if {"control", "attack"} <= _labels(chain) else "observed"
    scanner = str(finding.get("detected_by") or "").lower()
    if any(tool in scanner for tool in _TOOLS) or not finding.get("proof_outcome"):
        return "tool_reported"
    return "needs_review"


def _exchange(step: dict[str, Any], minimal: bool) -> Exchange:
    body = step.get("request_body")
    status = step.get("status")
    return Exchange(
        label=cut(step.get("label"), 60) or None,
        identity=cut(step.get("identity"), 80) or None,
        method=cut(step.get("method"), 12) or None,
        url=redact(cut(step.get("url"), 1000)) or None,
        request_headers=redact_headers(step.get("request_headers")),
        request_body=None if minimal or body is None else redact(cut(body, _MAX_BODY)),
        status=status if isinstance(status, int) else None,
        response_headers=redact_headers(step.get("response_headers")),
        body_excerpt=None if minimal else redact(cut(step.get("body_excerpt"), _MAX_BODY)),
        body_sha256=cut(step.get("body_sha256"), 64) or None,
    )


def _severity_basis(finding: dict[str, Any], klass: str) -> str:
    if klass in ("proven", "observed", "needs_review") and finding.get("test_id"):
        return "rating fixed by the FortKnoxx check"
    scanner = str(finding.get("detected_by") or "").lower()
    if "zap" in scanner:
        return "ZAP risk code"
    if finding.get("cvss_vector"):
        return f"advisory CVSS {cut(finding['cvss_vector'], 120)}"
    return "scanner rating"


def _steps(evidence: list[Exchange]) -> list[str]:
    if not evidence:
        return ["No request/response pair was recorded."]
    return [
        f"{n}. {e.label or 'request'}: as {e.identity or 'unknown user'}, {e.method or '?'} {e.url or '?'} "
        f"answered {e.status if e.status is not None else 'nothing'}"
        for n, e in enumerate(evidence, 1)
    ]


def _location(finding: dict[str, Any]) -> str:
    where = str(finding.get("url") or finding.get("file_path") or "not recorded")
    line = finding.get("line_start")
    is_file = not finding.get("url") and isinstance(line, int) and line > 0
    return redact(cut(f"{where}:{line}" if is_file else where, 500))


def _is_secret(finding: dict[str, Any]) -> bool:
    scanner = str(finding.get("detected_by") or "").lower()
    return any(name in scanner for name in _SECRET_SCANNERS) or finding.get("category") == "secret"


def _retest(finding: dict[str, Any]) -> str:
    status = str(finding.get("retest_status") or "not_retested")
    return status if status in ("fixed", "still_vulnerable", "inconclusive") else "not_retested"


def report_finding(finding: dict[str, Any], ref: str, kind: str, *, minimal: bool) -> ReportFinding:
    klass = classify(finding, kind)
    evidence = [_exchange(step, minimal) for step in _chain(finding)]
    bundle = finding.get("evidence_bundle") or {}
    command = bundle.get("reproduce") if isinstance(bundle, dict) else None
    remediation = finding.get("remediation") or finding.get("solution") or finding.get("fix_recommendation")
    scanner = cut(finding.get("detected_by") or "scanner", 80)
    # A secret finding never repeats what it matched: rule, file and line only.
    description = "A secret was found here." if _is_secret(finding) else plain(finding.get("description"))
    return ReportFinding(
        ref=ref,
        finding_id=str(finding.get("id") or ""),
        finding_class=klass,  # type: ignore[arg-type]
        proof_method=PROOF_METHODS.get(klass, f"{scanner}; static analysis of the code"),
        title=plain(finding.get("title") or "Security issue")[:300],
        severity=str(finding.get("severity") or "info").lower(),
        severity_basis=_severity_basis(finding, klass),
        check_id=cut(finding.get("test_id") or finding.get("rule_id"), 120) or None,
        scanner=scanner,
        cwe=cut(finding.get("cwe"), 40) or None,
        owasp=cut(finding.get("owasp_category"), 120) or None,
        location=_location(finding),
        description=description,
        reproduction_steps=_steps(evidence),
        reproduce_command=None if minimal or not command else redact(cut(command, 4000)),
        evidence=evidence,
        diff=None if minimal else (redact(cut(bundle.get("control_vs_attack_diff"), _MAX_BODY)) or None),
        remediation=plain(remediation) or None,
        remediation_source="tool" if remediation else "none",
        retest=_retest(finding),
        triage=_triage(finding),
    )


def _triage(finding: dict[str, Any]) -> dict[str, Any] | None:
    status = finding.get("triage_status")
    if not status:
        return None
    return {"status": cut(status, 40), "reason": plain(finding.get("triage_reason"))[:500] or None}


def _rank(finding: ReportFinding) -> tuple[int, int]:
    severity = _SEVERITIES.index(finding.severity) if finding.severity in _SEVERITIES else len(_SEVERITIES)
    return _CLASS_ORDER.index(finding.finding_class), severity


def build_findings(
    rows: list[dict[str, Any]], kind: str, *, minimal: bool
) -> tuple[list[ReportFinding], int]:
    """``(findings, how many are listed without evidence)``: by class, then severity."""
    built = [report_finding(row, "", kind, minimal=minimal) for row in rows]
    built.sort(key=_rank)
    out = []
    for n, finding in enumerate(built, 1):
        update: dict[str, Any] = {"ref": f"F-{n:03d}"}
        if n > MAX_WITH_EVIDENCE:
            update |= {"evidence": [], "diff": None, "reproduce_command": None,
                       "reproduction_steps": ["Evidence is in the finding record; this report lists the first "
                                              f"{MAX_WITH_EVIDENCE} findings with it."]}  # fmt: skip
        out.append(finding.model_copy(update=update))
    return out, max(0, len(out) - MAX_WITH_EVIDENCE)


def dismissed_row(finding: dict[str, Any]) -> Dismissed:
    dismissal = finding.get("dismissal") if isinstance(finding.get("dismissal"), dict) else {}
    return Dismissed(
        title=plain(finding.get("title") or "Security issue")[:300],
        severity=str(finding.get("severity") or "info").lower(),
        location=_location(finding),
        status=cut(finding.get("triage_status") or finding.get("stage") or "left out", 60),
        reason=plain(dismissal.get("reason") or finding.get("triage_reason") or finding.get("reason"))[:500]
        or None,
        by=cut(dismissal.get("decided_by") or dismissal.get("requested_by"), 80) or None,
    )
