"""Runs the injection proofs of one live scan and says, class by class, what happened (ADR-026).

Every class asked for ends as ``ran``, ``partial`` or ``not_run`` with a reason;
none is ever missing from the summary. A test that could not decide is counted
as undecided and listed. It is never counted as a refusal.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx

from engines.api_testing.checks import (
    injection_cmd,
    injection_sqli,
    open_redirect,
    path_traversal,
    reflected_xss,
    ssrf_checks,
    ssti_checks,
    xxe_checks,
)
from engines.api_testing.checks.injection_blind import Env
from engines.api_testing.identities import IdentitySession, OutOfScope, identity_from_auth_config
from engines.api_testing.injection_common import (
    ATTACK_CLASS,
    CLASSES,
    INJECTION,
    OWASP,
    BudgetSpent,
    Candidate,
    Injector,
    origin_of,
)
from engines.api_testing.ledger import attack_context
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.proof import ProofResult, ProofTest, run_proof
from engines.api_testing.recipes import LoginFailed

logger = logging.getLogger(__name__)

CHECKS: dict[str, Any] = {
    "sqli": injection_sqli, "cmd": injection_cmd, "ssrf": ssrf_checks, "xxe": xxe_checks, "ssti": ssti_checks,
    "path_traversal": path_traversal, "open_redirect": open_redirect, "xss": reflected_xss,
}  # fmt: skip
PER_ROUTE = frozenset({"xxe"})  # one test for a route, whichever of its fields led to it
MAX_PER_CLASS = 40  # inputs tried per class
MAX_REQUESTS = 3000
PER_CLASS_FLOOR = 150  # requests guaranteed to each class before any class draws on the shared pool
_LISTED = 50
NO_INPUT = "no input of the known routes fits this class"
SPENT = "the scan's allowance of injection requests was used up"


def max_requests() -> int:
    try:
        return max(1, min(int(os.environ.get("FORTKNOXX_INJECTION_MAX_REQUESTS", MAX_REQUESTS)), 20000))
    except ValueError:
        return MAX_REQUESTS


def per_class_floor() -> int:
    try:
        return max(1, min(int(os.environ.get("FORTKNOXX_INJECTION_PER_CLASS_FLOOR", PER_CLASS_FLOOR)), 20000))
    except ValueError:
        return PER_CLASS_FLOOR


@dataclass
class InjectionConfig:
    base_url: str
    classes: Sequence[str]
    primary_auth: dict[str, Any] | None = None
    budget: int = field(default_factory=max_requests)
    delay_s: float = 3.0
    wait_s: float = 6.0
    quiet_s: float = 2.0


@dataclass
class _Tally:
    inputs: int = 0
    tests: int = 0
    confirmed: int = 0
    likely: int = 0
    refused: int = 0  # the test ran and the flaw was not there
    undecided: int = 0
    not_started: int = 0  # no working starting request, or no callback address
    reasons: list[str] = field(default_factory=list)
    cut: str = ""

    def add(self, result: ProofResult) -> None:
        self.tests += 1
        if result.outcome in ("confirmed", "likely"):
            setattr(self, result.outcome, getattr(self, result.outcome) + 1)
        elif result.outcome == "not_vulnerable":
            self.refused += 1
        elif result.outcome == "skipped":
            self.not_started += 1
            self.reasons.append(result.reason)
        else:  # inconclusive, or a control that the oracle passed on
            self.undecided += 1

    def summary(self) -> dict[str, Any]:
        decided = self.confirmed + self.likely + self.refused + self.undecided
        if not self.inputs:
            status, reason = "not_run", NO_INPUT
        elif self.cut and not decided:
            status, reason = "not_run", self.cut
        elif self.cut:
            status, reason = "partial", self.cut
        elif self.tests and self.not_started == self.tests:
            status, reason = "not_run", max(set(self.reasons), key=self.reasons.count)
        else:
            status, reason = "ran", ""
        return {"status": status, "reason": reason, "inputs": self.inputs, "tests": self.tests,
                "confirmed": self.confirmed, "likely": self.likely, "refused": self.refused,
                "undecided": self.undecided, "not_started": self.not_started}  # fmt: skip


def _finding(cls: str, cand: Candidate, result: ProofResult) -> dict[str, Any] | None:
    # A control that behaved like the attack decides nothing here; it is listed, not reported.
    finding = result.to_finding() if result.outcome in ("confirmed", "likely") else None
    if finding is not None:
        finding.update(owasp_category=OWASP.get(cls, INJECTION), attack_class=ATTACK_CLASS[cls],
                       parameter=cand.name, parameter_in=cand.location)  # fmt: skip
    return finding


async def _run_class(cls: str, cands: list[Candidate], env: Env, out: dict[str, Any]) -> _Tally:
    check, tally, seen_routes = CHECKS[cls], _Tally(), set()
    fitting = [c for c in cands if check.applies(c)]
    if cls in PER_ROUTE:
        fitting = [c for c in fitting if (c.method, c.template) not in seen_routes
                   and not seen_routes.add((c.method, c.template))]  # fmt: skip
    tally.inputs = len(fitting)
    if len(fitting) > MAX_PER_CLASS:
        out["left_out"].append({"class": cls, "inputs": len(fitting) - MAX_PER_CLASS})
    for cand in fitting[:MAX_PER_CLASS]:
        for test in check.build(cand, env):
            try:
                with attack_context(ATTACK_CLASS[cls], "primary"):
                    result = await run_proof(test)
            except BudgetSpent:
                tally.cut = SPENT
                return tally
            except (SessionUnavailable, LoginFailed, OutOfScope) as exc:
                result = ProofResult(test, "skipped", str(exc)[:200], [])
            tally.add(result)
            _note(cls, cand, test, result, out)
            if result.outcome == "confirmed":
                break  # shown once for this input; the other ways of showing it add only requests
    return tally


def _note(cls: str, cand: Candidate, test: ProofTest, result: ProofResult, out: dict[str, Any]) -> None:
    if (finding := _finding(cls, cand, result)) is not None:
        out["findings"].append(finding)
    elif result.outcome in ("inconclusive", "informational") and len(out["undecided"]) < _LISTED:
        out["undecided"].append({"class": cls, "test_id": test.test_id, "target": cand.template,
                                 "parameter": cand.name, "reason": result.reason[:200]})  # fmt: skip


async def run_one(
    cls: str, cand: Candidate, session: IdentitySession, base_url: str, callbacks: Any, *, budget: int
) -> dict[str, Any]:
    """One class on one input, for a caller that chose the input (the agent). Same proofs, same allow-list."""
    inj = Injector(session, origin_of(base_url), budget)
    out: dict[str, Any] = {"findings": [], "undecided": [], "left_out": []}
    if not CHECKS[cls].applies(cand):
        return {"summary": {"status": "not_run", "reason": NO_INPUT, "tests": 0}, "requests_sent": 0, **out}
    tally = await _run_class(cls, [cand], Env(inj, callbacks), out)
    return {"summary": tally.summary(), "requests_sent": inj.sent, **out}


async def run_injection_tests(
    cfg: InjectionConfig, client: httpx.AsyncClient, candidates: list[Candidate], callbacks: Any
) -> dict[str, Any]:
    """``{"findings": [...], "summary": {...}}``. Classes are run in the order of ``CLASSES``."""
    session = IdentitySession(identity_from_auth_config("primary", cfg.primary_auth), client)
    inj = Injector(session, origin_of(cfg.base_url), cfg.budget)
    env = Env(inj, callbacks, delay_s=cfg.delay_s, wait_s=cfg.wait_s, quiet_s=cfg.quiet_s)
    out: dict[str, Any] = {"findings": [], "undecided": [], "left_out": []}
    classes: dict[str, Any] = {}
    # Each class gets a guaranteed floor of the budget so the first classes cannot starve
    # the last ones (a big app's SQL and command inputs used to spend it all before path
    # traversal, open redirect and XSS ran). What is left over is a shared pool the classes
    # draw from in order, so a class with many inputs can still use more than its floor.
    requested = [c for c in CLASSES if c in set(cfg.classes)]
    floor = min(per_class_floor(), cfg.budget // len(requested)) if requested else 0
    shared = max(0, cfg.budget - floor * len(requested))
    for cls in requested:
        if inj.sent >= cfg.budget:
            classes[cls] = {"status": "not_run", "reason": SPENT}
            continue
        inj.max_requests = min(cfg.budget, inj.sent + floor + shared)
        before = inj.sent
        tally = await _run_class(cls, candidates, env, out)
        shared -= max(0, (inj.sent - before) - floor)  # repay what this class took from the pool
        classes[cls] = tally.summary()
    spent = inj.sent >= cfg.budget
    summary = {
        "classes": classes, "inputs": len(candidates), "requests_sent": inj.sent, "request_allowance": cfg.budget,
        "allowance_used_up": spent, "undecided": out["undecided"], "left_out": out["left_out"],
        "callbacks": getattr(callbacks, "unavailable", "") or "",
    }  # fmt: skip
    return {"findings": out["findings"], "summary": summary}
