"""Validation Gate — a deterministic, static "is this finding worth a human's
time?" pass, adapted from the bug-bounty 7-question triage discipline.

WHY: FortKnoxx surfaces candidates from ~30 scanners plus heuristic AI engines
(IDOR, business-logic, race, the new static LLM-injection rules). Many are
genuine-but-unconfirmable from source alone. Rather than drop them (the
false-positive filter already protects against that) this gate *scores* each
finding against seven concrete, computable questions and nudges its confidence
so high-signal, reachable, first-party findings rank above test-folder noise.

This is intentionally deterministic — no LLM, no DB, no network — so it is
cheap, repeatable, and unit-testable. It runs AFTER the false-positive filter
and BEFORE (optional) LLM triage, annotating each finding with a
``validation_gate`` block the LLM pass and the UI can both consume.

It NEVER removes a finding and NEVER hides critical/high severity — it only
annotates and adjusts ``confidence_score``.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Optional

logger = logging.getLogger(__name__)

# --- signal vocabularies ---------------------------------------------------- #

# Paths that are not the user's own source — third-party / generated.
_NON_FIRST_PARTY = (
    "node_modules/", "vendor/", "venv/", ".venv/", "site-packages/",
    "/dist/", "/build/", "/out/", "/.next/", "__generated__/", "__pycache__/",
    ".git/", "third_party/", "bower_components/",
)

# Path words of tests / examples / fixtures — real but low report-value.
# Whole words, so that "latest" or "inspector" don't count.
_TEST_EXAMPLE = frozenset({
    "test", "tests", "testing", "testdata", "spec", "specs", "example", "examples", "sample",
    "samples", "fixture", "fixtures", "mock", "mocks", "demo", "docs", "e2e",
})

# File-name signals that the code is reachable from an external entry point.
_ENTRYPOINT = (
    "route", "controller", "handler", "/api/", "view", "endpoint", "server",
    "urls", "resolver", "middleware", "/app/", "index.", "main.",
)

# Vulnerability classes that historically carry the most real, exploitable bugs.
_HIGH_SIGNAL_KEYWORDS = (
    "secret", "credential", "password", "api key", "api_key", "token",
    "private key", "private_key", "sql injection", "sqli", "command injection",
    "rce", "remote code", "deserial", "ssrf", "xxe", "path traversal",
    "prototype pollution", "mass assignment", "prompt injection",
)
_HIGH_SIGNAL_CWES = {
    "77", "78", "79", "89", "90", "94", "287", "306", "502", "611",
    "639", "798", "915", "918", "1321", "1426",
}

# Class keywords implying attacker-controlled input is part of the finding.
_TAINT_CLASS = (
    "injection", "xss", "cross-site", "sqli", "ssrf", "idor", "traversal",
    "lfi", "rfi", "deserial", "prompt", "open-redirect", "open redirect",
    "xxe", "command", "ssti", "csrf", "auth", "mass assignment",
    "prototype pollution",
)

# Sink keywords — where tainted data does damage.
_DANGEROUS_SINK = (
    "exec", "eval", "system", "subprocess", "query", "execute", "render",
    "deserial", "unserialize", "prompt", "load", "spawn", "popen",
)

# Tokens that suggest a sanitizer is present on the path.
_SANITIZER_TOKENS = (
    "sanitize", "escape", "bleach", "validate", "parameteriz", "allowlist",
    "whitelist", "encode", "quote", "clean(",
)


# --- helpers ---------------------------------------------------------------- #


def _text(value: Any) -> str:
    """Lowercase a possibly list/None value into a searchable string."""
    if isinstance(value, list):
        return " ".join(str(v) for v in value).lower()
    if value is None:
        return ""
    return str(value).lower()


def _cwe_number(issue: dict) -> str:
    raw = _text(issue.get("cwe") or issue.get("cwe_id"))
    digits = "".join(c if c.isdigit() else " " for c in raw).split()
    return digits[0] if digits else ""


def _haystack(issue: dict) -> str:
    return " ".join(
        _text(issue.get(k))
        for k in ("category", "owasp_category", "title", "description", "rule_id")
    )


# --- the seven questions ---------------------------------------------------- #


def evaluate_gate(issue: dict) -> dict:
    """Answer the seven questions for one finding.

    Each answer is True / False / None (unknown). Returns the structured
    ``validation_gate`` block (questions + score + verdict).
    """
    path = _text(issue.get("file_path") or issue.get("file"))
    hay = _haystack(issue)
    snippet = _text(issue.get("code_snippet") or issue.get("code") or issue.get("snippet"))
    cwe = _cwe_number(issue)

    is_taint_class = any(k in hay for k in _TAINT_CLASS)

    q: dict[str, Optional[bool]] = {}

    # Q1: first-party source (not vendored / generated)?
    first_party = not any(marker in path for marker in _NON_FIRST_PARTY)
    q["first_party"] = first_party

    # Q2: not a test / example / fixture?
    q["not_test_or_example"] = not _TEST_EXAMPLE & set(re.split(r"[^a-z0-9]+", path))

    # Q3: attacker-controllable source involved?
    has_dataflow = bool(issue.get("dataflow") or issue.get("sources"))
    q["attacker_reachable_source"] = True if (is_taint_class or has_dataflow) else None

    # Q4: a dangerous sink present?
    q["dangerous_sink"] = True if any(k in hay or k in snippet for k in _DANGEROUS_SINK) else None

    # Q5: historically high-signal class?
    q["high_signal_class"] = (
        cwe in _HIGH_SIGNAL_CWES or any(k in hay for k in _HIGH_SIGNAL_KEYWORDS)
    )

    # Q6: reachable from an external entry point (best-effort)? Only meaningful
    # for first-party code — an entry-looking filename inside node_modules does
    # not make the user's app reachable there.
    q["reachable_from_entry"] = (
        True if (first_party and any(m in path for m in _ENTRYPOINT)) else None
    )

    # Q7: no sanitizer visible on the path?
    if any(tok in snippet for tok in _SANITIZER_TOKENS):
        q["sanitizer_absent"] = False
    elif is_taint_class:
        q["sanitizer_absent"] = True
    else:
        q["sanitizer_absent"] = None

    score, passed, total = _score(q)
    verdict = _verdict(score)
    if verdict == "likely_real" and not (first_party and q["not_test_or_example"]):
        verdict = "needs_context"  # a high-signal class doesn't make test or vendored code exploitable
    return {
        "questions": q,
        "score": round(score, 3),
        "verdict": verdict,
        "passed": passed,
        "total": total,
        "rationale": _rationale(q, verdict),
    }


# Weights — strong real/noise signals count more than weak heuristics.
_WEIGHTS = {
    "first_party": 2.0,
    "not_test_or_example": 1.0,
    "attacker_reachable_source": 2.0,
    "dangerous_sink": 1.0,
    "high_signal_class": 2.0,
    "reachable_from_entry": 1.0,
    "sanitizer_absent": 1.0,
}


def _score(q: dict[str, Optional[bool]]) -> tuple[float, int, int]:
    """Weighted score in [0,1]. Unknown (None) counts as neutral (0.5)."""
    num = 0.0
    passed = 0
    for key, weight in _WEIGHTS.items():
        ans = q.get(key)
        value = 0.5 if ans is None else (1.0 if ans else 0.0)
        if ans is True:
            passed += 1
        num += weight * value
    return num / sum(_WEIGHTS.values()), passed, len(_WEIGHTS)


def _verdict(score: float) -> str:
    if score >= 0.66:
        return "likely_real"
    if score >= 0.4:
        return "needs_context"
    return "likely_noise"


def _rationale(q: dict[str, Optional[bool]], verdict: str) -> str:
    bits = []
    if q.get("first_party") is False:
        bits.append("third-party/generated code")
    if q.get("not_test_or_example") is False:
        bits.append("test/example path")
    if q.get("high_signal_class") is True:
        bits.append("high-signal class")
    if q.get("attacker_reachable_source") is True:
        bits.append("attacker-controllable input")
    if q.get("sanitizer_absent") is False:
        bits.append("sanitizer present")
    return f"{verdict}: " + (", ".join(bits) if bits else "heuristic baseline")


# --- public entry point ----------------------------------------------------- #


def apply_validation_gate(issues: list[dict]) -> list[dict]:
    """Annotate each finding with a ``validation_gate`` block and nudge its
    ``confidence_score`` by the gate verdict.

    The confidence multiplier ranges 0.5x (likely noise) → 1.0x (likely real),
    so noise is demoted but nothing is zeroed out or removed. Critical/high
    severity visibility is unaffected — the false-positive filter keeps those
    regardless of confidence.
    """
    counts = {"likely_real": 0, "needs_context": 0, "likely_noise": 0}
    for issue in issues or []:
        try:
            gate = evaluate_gate(issue)
            issue["validation_gate"] = gate
            counts[gate["verdict"]] += 1

            factor = 0.5 + 0.5 * gate["score"]
            base = issue.get("confidence_score")
            if isinstance(base, (int, float)):
                issue["confidence_score"] = round(min(max(base * factor, 0.0), 1.0), 3)
                issue["confidence_label"] = _confidence_label(issue["confidence_score"])
        except Exception as exc:  # noqa: BLE001 — gate must never break a scan
            logger.warning("Validation gate failed for a finding, skipping: %s", exc)
    logger.info(
        "Validation gate: %d likely_real, %d needs_context, %d likely_noise",
        counts["likely_real"], counts["needs_context"], counts["likely_noise"],
    )
    return issues


def _confidence_label(score: float) -> str:
    """Mirror the labels used by utils.false_positive_filter for consistency."""
    if score >= 0.85:
        return "Very High"
    if score >= 0.75:
        return "High"
    if score >= 0.5:
        return "Medium"
    return "Low"
