"""Stored findings and scan facts -> one channel-neutral message, cut and masked.

Nothing that proves a finding leaves the product: no snippet, no evidence, and no
description of anything a live test, an agent or a model wrote (it can quote ids,
responses and other people's data). The message never says "clean" or "passed".
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from engines.api_testing.ingest.model import mask_url
from engines.triage.evidence_gate import NEEDS_REVIEW
from engines.triage.placeholder_secrets import is_secret_finding
from services.notify.masking import mask_names
from services.notify.models import Counts, Detail, Event, FindingLine, GateSummary, Notification
from services.pull_requests.report import scan_url
from services.scan_pipeline.llm_review import mask_secrets

MAX_FINDINGS = 10
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+")
_PROOF_FIELDS = ("url", "method", "evidence_bundle", "proof_outcome", "runtime_verified")
_STATIC_KINDS = frozenset({"repository", "pull_request", "runner"})


def clean(text: Any, limit: int, mask: Callable[[str], str] = mask_names) -> str:
    """One line, no control or direction-override characters, no secrets, bounded."""
    cut = str(text or "")[: limit * 4]  # masking a megabyte to keep 200 characters is wasted work
    return mask(_CONTROL.sub(" ", cut).strip())[:limit]


def severity_of(finding: Mapping[str, Any]) -> str:
    value = finding.get("severity")
    if isinstance(value, list):
        value = value[0] if value else ""
    return str(value or "").lower()


def _is_static(finding: Mapping[str, Any], scan_kind: str) -> bool:
    """Only what is positively a code or dependency finding from a scanner."""
    if scan_kind not in _STATIC_KINDS or any(finding.get(name) for name in _PROOF_FIELDS):
        return False
    if str(finding.get("file_path") or "").lower().startswith(("http://", "https://")):
        return False
    by_model = str(finding.get("detected_by") or "").endswith("(AI)")
    return not by_model and finding.get("severity_source") != "llm"


def _masked_address(url: str) -> str:
    """Without the query, masked segment by segment: as one token a whole address looks random."""
    parts = urlsplit(mask_url(_CONTROL.sub(" ", url[:1200])))
    path = "/".join(mask_names(segment) for segment in parts.path.split("/"))
    return urlunsplit((parts.scheme, mask_names(parts.netloc), path, "", ""))


def _location(finding: Mapping[str, Any]) -> str:
    target = str(finding.get("url") or finding.get("file_path") or "")
    if target.lower().startswith(("http://", "https://")):
        method = str(finding.get("method") or "").upper()
        try:
            target = _masked_address(target)
        except ValueError:  # not a URL after all: say nothing rather than something unmasked
            target = ""
        return clean(f"{method} {target}".strip(), 300, str)  # masked above
    line = finding.get("line_start")
    return clean(f"{target}:{line}" if target and isinstance(line, int) and line > 0 else target, 300)


def _line(finding: Mapping[str, Any], scan_kind: str, detail: Detail) -> FindingLine:
    rule = clean(finding.get("rule_id") or finding.get("test_id") or finding.get("category"), 100)
    secret = is_secret_finding(dict(finding))
    described = detail is Detail.FULL and not secret and _is_static(finding, scan_kind)
    remediation = finding.get("remediation") or finding.get("recommendation")
    return FindingLine(
        severity=clean(severity_of(finding), 20),
        title=(rule or "Secret") if secret else clean(finding.get("title"), 200),
        location=_location(finding),
        rule=rule,
        description=clean(finding.get("description"), 4000, mask_secrets) if described else "",
        remediation=clean(remediation, 2000, mask_secrets) if described else "",
    )


def count_findings(findings: Sequence[Mapping[str, Any]]) -> Counts:
    """Critical and high ones, with those held for review counted apart."""
    listed = [f for f in findings if f.get("triage_tier") != NEEDS_REVIEW]
    return Counts(
        critical=sum(severity_of(f) == "critical" for f in listed),
        high=sum(severity_of(f) == "high" for f in listed),
        held_for_review=len(findings) - len(listed),
    )


def _counts(events: Sequence[Event], findings: list[dict[str, Any]]) -> Counts:
    given = next((e.counts for e in events if e.counts is not None), None)
    if given is None:
        return count_findings(findings)
    names = [clean(n, 60) for n in given.not_run_scanners[:30]]
    return given.model_copy(update={"not_run_scanners": names})


def build(events: Sequence[Event], *, delivery_id: str, detail: Detail) -> Notification:
    """One message for events that share a source."""
    first = events[0]
    unique = {str(f.get("id") or id(f)): f for e in events for f in e.findings}
    ordered = sorted(unique.values(), key=lambda f: _RANK.get(severity_of(f), 4))
    shown = [] if detail is Detail.COUNTS else ordered[:MAX_FINDINGS]
    return Notification(
        delivery_id=delivery_id,
        events=list(dict.fromkeys(e.name for e in events)),
        repository=clean(first.repository, 100),
        scan_id=first.scan_id,
        scan_kind=first.scan_kind,
        status=clean(first.status, 30),
        gate=next((e.gate for e in events if e.gate is not None), None),
        counts=_counts(events, ordered),
        findings=[_line(f, first.scan_kind, detail) for f in shown],
        more_count=len(ordered) - len(shown),
        link=scan_url({"id": first.scan_id}) if first.scan_id else None,
    )


def gate_summary(verdict: Mapping[str, Any]) -> GateSummary:
    """Codes and a count from ``scan_verdict.verdict``: its reason texts name endpoints and roles."""
    access = verdict.get("access_changes") or {}
    checks = {
        "scan_incomplete": verdict.get("scan_completeness") == "PARTIAL",
        "severity_breach": bool(verdict.get("breach_count")),
        "known_exploited": any(b.get("kev") for b in verdict.get("breaches") or []),
        "access_widened": bool(access.get("widened") or access.get("new_outsider_access")),
    }
    return GateSummary(
        passed=bool(verdict.get("passed")),
        breach_count=int(verdict.get("breach_count") or 0),
        reason_codes=[code for code, hit in checks.items() if hit],
    )
