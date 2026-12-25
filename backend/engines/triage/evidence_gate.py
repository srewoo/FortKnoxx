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

from services.finding_triage import settled_status

IN_TEST_CODE = "in test code, which doesn't run in production"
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


# (fragment of the category or rule id, file pattern, reason): rule/context pairs where the
# rule's premise cannot hold. Angular compiles template bindings into DOM
# property sets, so attribute-quoting rules for string templates don't apply.
CONTEXT_FALSE_POSITIVES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("unquoted-attribute-var", re.compile(r"\.component\.html$"),
     "Angular template binding (compiled, not string-interpolated)"),
    # Fires on every obj[key]; it doesn't look at where the key comes from.
    ("security/detect-object-injection", re.compile(""),
     "this ESLint rule reports every obj[key] access, whether or not an attacker controls the key"),
    # Horusec "Alert statements should not be used".
    ("HS-JAVASCRIPT-16", re.compile(""),
     "an alert(), confirm() or prompt() call is a leftover or a design choice, not a vulnerability"),
)


def enabled() -> bool:
    return os.environ.get("FORTKNOXX_EVIDENCE_GATE", "1") != "0"


def review_reason(finding: dict[str, Any]) -> str | None:
    """Why a finding lacks evidence, or None if it is evidence-backed."""
    status = settled_status(finding)  # a requested dismissal decides nothing yet
    decided = status in ("confirmed", "remediation", "false_positive")
    if finding.get("in_test_code") and not decided:
        return IN_TEST_CODE  # even with a proven data flow
    if finding.get("runtime_verified") or (finding.get("dataflow") or {}).get("status") == "confirmed":
        return None
    if status in ("confirmed", "remediation"):
        return None  # a person confirmed it
    if status == "false_positive":
        return f"not an issue: {finding.get('triage_reason') or 'no reason given'}"
    if finding.get("review_hint"):
        return str(finding["review_hint"])
    rule = f"{finding.get('category') or ''} {finding.get('rule_id') or ''}"
    path = str(finding.get("file_path") or "")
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
