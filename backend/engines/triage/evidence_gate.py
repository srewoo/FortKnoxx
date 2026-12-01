"""Evidence gate: separate evidence-backed findings from unverified guesses.

Measured on OWASP Juice Shop, 37 of 49 false positives came from heuristic
engines (Auth AI, Business Logic AI, API fuzzer static mode) and from
findings pinned to line 1 of a whole file. Those engines have no runtime
verification, so their output is a lead, not a finding.

Findings that fail the gate are NOT dropped: they are stored with
``triage_tier = "needs_review"`` and served by the review endpoint, but
excluded from the default finding list, severity counts and reports.
Rollback: ``FORTKNOXX_EVIDENCE_GATE=0``.
"""

from __future__ import annotations

import os
import re
from typing import Any

NEEDS_REVIEW = "needs_review"
CONFIRMED_QUERY: dict[str, Any] = {"triage_tier": {"$ne": NEEDS_REVIEW}}

# Engines whose findings are pattern guesses without runtime confirmation.
HEURISTIC_ENGINES = frozenset({
    "Auth Scanner (AI)",
    "Business Logic Scanner (AI)",
    "api_fuzzer",
    "ML Pattern Detector (experimental)",
    "Zero-Day Detector (AI)",  # legacy label on stored data
})


# (rule id fragment, file pattern, reason): rule/context pairs where the
# rule's premise cannot hold. Angular compiles template bindings into DOM
# property sets, so attribute-quoting rules for string templates don't apply.
CONTEXT_FALSE_POSITIVES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("unquoted-attribute-var", re.compile(r"\.component\.html$"),
     "Angular template binding (compiled, not string-interpolated)"),
)


def enabled() -> bool:
    return os.environ.get("FORTKNOXX_EVIDENCE_GATE", "1") != "0"


def review_reason(finding: dict[str, Any]) -> str | None:
    """Why a finding lacks evidence, or None if it is evidence-backed."""
    if finding.get("runtime_verified") or (finding.get("dataflow") or {}).get("status") == "confirmed":
        return None
    rule, path = str(finding.get("category") or ""), str(finding.get("file_path") or "")
    for fragment, pattern, why in CONTEXT_FALSE_POSITIVES:
        if fragment in rule and pattern.search(path):
            return why
    if finding.get("detected_by") in HEURISTIC_ENGINES:
        return "heuristic engine without runtime verification"
    if _is_runtime(finding):
        # DAST findings are located by URL, not by source line.
        if str(finding.get("severity") or "").lower() == "info":
            return "informational alert (no vulnerability claimed)"
        return None
    line = finding.get("line_start") or 0
    if line <= 1 and not str(finding.get("code_snippet") or "").strip():
        return "no source location (file-level claim)"
    return None


def _is_runtime(finding: dict[str, Any]) -> bool:
    path = str(finding.get("file_path") or "")
    return bool(finding.get("url")) or path.startswith(("http://", "https://")) or \
        str(finding.get("category") or "") in ("DAST", "api-contract")


def apply_evidence_gate(findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return ``(confirmed, needs_review)``; tags the review ones in place."""
    confirmed, review = [], []
    for f in findings:
        reason = review_reason(f)
        if reason is None:
            confirmed.append(f)
        else:
            f["triage_tier"] = NEEDS_REVIEW
            f["review_reason"] = reason
            review.append(f)
    return confirmed, review
