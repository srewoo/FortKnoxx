"""Proof protocol for live tests (PRD F14 + negative control; task 2.2).

Every live test (BL, AB, MA, INJ…) is a ``ProofTest`` with four parts:

* ``baseline`` — the legitimate request must succeed; otherwise the test
  is skipped and the reason recorded (we cannot test what we cannot reach).
* ``control``  — the *nearest legitimate request* evaluated with the same
  oracle. If the oracle passes here, the oracle passes on anything and the
  test is rejected (``invalid_oracle``), never reported.
* ``attack``   — repeated ``repeats`` times; the oracle decides each run.
* ``oracle``   — a deterministic check: marker, read-back, callback,
  timing (≥ 3× baseline p95, twice) or content signature.

Outcomes: ``confirmed`` (every attack run passed and the control failed),
``likely`` (some runs passed), ``informational`` (oracle rejected or the
attack never passed but something is worth noting), ``skipped``,
``not_vulnerable`` (refused every time) and ``inconclusive`` (the test ran but
nothing could decide it). Only ``confirmed`` findings reach the main list.
"""

from __future__ import annotations

import json
import re
import statistics
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx

from engines.api_testing.egress import cleanup_window
from engines.api_testing.evidence import Step, build_evidence

Outcome = Literal["confirmed", "likely", "informational", "skipped", "not_vulnerable", "inconclusive"]
_ERROR_KEYS = ("error", "errors", "err", "exception", "fault")
_ERROR_TEXT = re.compile(r"\b(?:access denied|forbidden|unauthori[sz]ed|not found|permission denied|"
                         r"invalid token|not allowed)\b", re.IGNORECASE)


def is_real_success(resp: httpx.Response | None) -> bool:
    """2xx whose body is not an error envelope (a 200 with ``{"error": …}`` is a failure)."""
    if resp is None or not 200 <= resp.status_code < 300:
        return False
    text = resp.text.strip()
    try:
        doc = json.loads(text) if text else None
    except ValueError:
        return not _ERROR_TEXT.search(text[:500])
    if isinstance(doc, dict):
        if any(doc.get(k) for k in _ERROR_KEYS):
            return False
        if doc.get("success") is False or str(doc.get("status", "")).lower() in {"error", "fail", "failed"}:
            return False
    return True


@dataclass
class Verdict:
    passed: bool
    kind: str  # marker | read_back | callback | timing | signature
    detail: str = ""
    # Why the oracle could not tell either way; a verdict with this set is never a refusal.
    undecided: str = ""


@dataclass
class Run:
    """One step's outcome: the steps it took and the oracle verdict."""

    steps: list[Step] = field(default_factory=list)
    ok: bool = True
    why: str = ""  # why a step that is not ok could not be run, in one sentence
    verdict: Verdict | None = None
    elapsed_s: float = 0.0


Phase = Callable[[], Awaitable[Run]]
# A finding names its method, so it is joined to the right handler in the code and not to a sibling
# on the same path (a proven PUT must not be reported against the DELETE handler).
METHOD_OF = {
    **dict.fromkeys(("FK-BL001", "FK-BL002", "FK-BL003", "FK-BL004", "FK-BL010", "FK-BL011", "FK-BL014"), "GET"),
    "FK-SDE004": "GET",
    "FK-BL005": "PUT",
    "FK-BL006": "DELETE",
    **dict.fromkeys(("FK-MA001", "FK-MA002"), "POST"),
}


@dataclass
class ProofTest:
    test_id: str
    title: str
    cwe: str
    severity: str
    target: str  # templated route or URL, for the finding location
    baseline: Phase
    control: Phase
    attack: Phase
    cleanup: Callable[[], Awaitable[None]] | None = None
    description: str = ""
    repeats: int = 2
    # Cap for tests whose premise is weaker (e.g. privacy of the object not
    # established): a passing run is reported as "likely", never "confirmed".
    max_outcome: Outcome = "confirmed"
    cap_reason: str = ""  # why it was capped, in one plain sentence
    keeps_severity: bool = False  # "likely" here is doubt about intent, not about what was seen
    # (endpoint, role) this test decides, for the access matrix (task 3.4).
    cell: tuple[str, str] | None = None
    # The method of the request that proves it; None: the usual one for this test id (see METHOD_OF).
    method: str | None = None
    errored: bool = False  # the test could not be carried out; never read as a refusal
    left_data: bool = False  # it changed something it could not undo
    left_listed: bool = False  # what it left is in the creation ledger, with its URL


@dataclass
class ProofResult:
    test: ProofTest
    outcome: Outcome
    reason: str
    steps: list[Step]
    attack_passes: int = 0
    kind: str | None = None  # what the oracle saw, see Verdict.kind

    def to_finding_evidence(self) -> dict[str, Any]:
        return build_evidence(self.steps)

    def _status(self) -> str:
        """Why this is in the review list and not proven, in plain words."""
        if self.reason.startswith("invalid_oracle"):
            return ("Not proven: a request that should have been refused got the same result, so this may be open "
                    "to everyone by design. What was tested:")
        if self.attack_passes and self.attack_passes < self.test.repeats:
            return f"Not proven: seen in {self.attack_passes} of {self.test.repeats} attempts. What was tested:"
        if self.test.cap_reason and self.test.max_outcome != "confirmed":
            return f"Not proven: {self.test.cap_reason} What was tested:"
        return "Needs a decision: the effect was seen, but whether it is a flaw depends on the application."

    def to_finding(self) -> dict[str, Any] | None:
        if self.outcome in ("skipped", "not_vulnerable", "inconclusive"):
            return None
        t = self.test
        confirmed = self.outcome == "confirmed"
        return {
            "title": t.title,
            "test_id": t.test_id,
            "rule_id": t.test_id,
            "severity": t.severity if confirmed or (t.keeps_severity and self.outcome == "likely") else "info",
            "cwe": t.cwe,
            "owasp_category": "A01:2021 - Broken Access Control",
            "category": "DAST",
            "description": (t.description or t.title) if confirmed else f"{self._status()} {t.description or t.title}",
            "file_path": t.target,
            "method": t.method or METHOD_OF.get(t.test_id),
            "url": t.target,
            "line_start": 1,
            "line_end": 1,
            "detected_by": "FortKnoxx Proof Protocol",
            "proof_outcome": self.outcome,
            "proof_reason": self.reason,
            "proof_kind": self.kind,
            "runtime_verified": confirmed,
            "evidence_bundle": build_evidence(self.steps),
            **({} if confirmed else {"triage_tier": "needs_review"}),
        }


def _decide(test: ProofTest, steps: list[Step], passes: int, kind: str | None, unknown: str) -> ProofResult:
    """The outcome of the attack runs, once baseline and control have held."""
    seen = f"oracle passed {passes}/{test.repeats}"
    if passes == test.repeats and test.max_outcome == "confirmed":
        return ProofResult(test, "confirmed", f"{seen}, control failed", steps, passes, kind)
    if passes == test.repeats:
        capped = f"{seen}; capped: {test.cap_reason or test.description}"
        return ProofResult(test, "likely", capped, steps, passes)
    if passes:
        return ProofResult(test, "likely", seen, steps, passes)
    if unknown:
        return ProofResult(test, "inconclusive", unknown, steps)
    return ProofResult(test, "not_vulnerable", "oracle never passed", steps)


async def _phases(test: ProofTest, steps: list[Step]) -> ProofResult:
    """Baseline → control → attack × repeats."""
    base = await test.baseline()
    steps += base.steps
    if not base.ok:
        return ProofResult(test, "skipped", base.why or "baseline did not succeed", steps)
    control = await test.control()
    steps += control.steps
    if not control.ok:
        return ProofResult(test, "skipped", control.why or "the control did not succeed", steps)
    if control.verdict and control.verdict.passed:
        return ProofResult(test, "informational", "invalid_oracle: oracle passed on the negative control", steps)
    passes, kind, unknown = 0, None, ""
    for _ in range(max(1, test.repeats)):
        attack = await test.attack()
        steps += attack.steps
        if attack.verdict and attack.verdict.passed:
            passes, kind = passes + 1, attack.verdict.kind
        elif attack.verdict:
            unknown = attack.verdict.undecided or unknown
    return _decide(test, steps, passes, kind, unknown)


_NOT_ANSWERED = "a request was not answered (it timed out or failed), so this was not decided"


async def run_proof(test: ProofTest) -> ProofResult:
    """Run the phases; always runs cleanup, also after an error, a stop or a cancel."""
    steps: list[Step] = []
    try:
        result = await _phases(test, steps)
    finally:
        if test.cleanup:
            with cleanup_window():
                await test.cleanup()
    # Silence is not a refusal: with a request unanswered, nothing negative can be concluded.
    if result.outcome not in ("confirmed", "likely") and any(s.status is None for s in steps):
        test.errored = True
        return ProofResult(test, "inconclusive", _NOT_ANSWERED, steps)
    return result


# ---------------------------------------------------------------- oracles

def marker_oracle(resp: httpx.Response | None, marker: str) -> Verdict:
    hit = bool(resp is not None and is_real_success(resp) and marker in resp.text)
    return Verdict(hit, "marker", f"marker {'found' if hit else 'absent'}")


def signature_oracle(resp: httpx.Response | None, pattern: re.Pattern[str]) -> Verdict:
    hit = bool(resp is not None and pattern.search(resp.text or ""))
    return Verdict(hit, "signature", pattern.pattern[:80])


def timing_oracle(baseline_s: list[float], attack_s: list[float]) -> Verdict:
    """Passes when every attack sample is ≥ 3× the baseline p95 (needs ≥ 2 attack samples)."""
    if len(baseline_s) < 2 or len(attack_s) < 2:
        return Verdict(False, "timing", "not enough samples")
    p95 = statistics.quantiles(baseline_s, n=20)[-1] if len(baseline_s) >= 3 else max(baseline_s)
    hit = all(s >= 3 * p95 for s in attack_s)
    return Verdict(hit, "timing", f"p95={p95:.3f}s attack={[round(s, 3) for s in attack_s]}")


async def timed(fn: Callable[[], Awaitable[httpx.Response]]) -> tuple[httpx.Response, float]:
    start = time.perf_counter()
    resp = await fn()
    return resp, time.perf_counter() - start
