"""Read each access test's result against the declaration (ADR-024).

Only access tests are judged. Every other finding passes through untouched, or "POST is allowed
for this role" would delete a privilege-escalation finding. A result is never upgraded here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from engines.api_testing.checks.bl_read import credential_fields
from engines.api_testing.expected.coverage import untested
from engines.api_testing.expected.decide import Actor, Expectation, decide
from engines.api_testing.expected.model import AccessPolicy
from engines.api_testing.proof import METHOD_OF, ProofResult

ACCESS_TESTS = frozenset(
    {"FK-BL001", "FK-BL002", "FK-BL003", "FK-BL005", "FK-BL006", "FK-BL008", "FK-BL010", "FK-BL011",
     "FK-BL015", "FK-BL016"}
)  # fmt: skip
_FUNCTION_LEVEL = frozenset({"FK-BL010"})  # the request names nobody's object
_METHODS = {**METHOD_OF, "FK-BL008": "PUT", "FK-BL015": "POST", "FK-BL016": "POST"}
_REFUSALS = (401, 403, 404)
KINDS = ("unexpected_access", "unexpected_denial", "as_declared", "inconclusive", "not_tested", "undeclared")


@dataclass
class Judged:
    results: list[ProofResult]  # what may still become a finding
    rows: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)


def _seat(result: ProofResult) -> str:
    """Who sent the attack: the steps say so; the matrix cell is the fallback."""
    for step in result.steps:
        if step.label == "attack":
            return step.identity
    cell = result.test.cell
    if result.test.test_id == "FK-BL011" or (cell and cell[1] == "anonymous"):
        return "anonymous"
    return "admin" if cell and cell[1] == "admin" else "secondary"


def _request(result: ProofResult) -> tuple[str, str]:
    test = result.test
    method = (
        test.method or _METHODS.get(test.test_id) or (test.cell[0].split(" ", 1)[0] if test.cell else "GET")
    )
    path = urlparse(test.target).path if "://" in test.target else test.target
    return method.upper(), path or "/"


def _refused(result: ProofResult) -> bool:
    """Every attack was answered 401, 403 or 404. A 200 without a signal is not a refusal."""
    statuses = [s.status for s in result.steps if s.label == "attack"]
    return bool(statuses) and all(status in _REFUSALS for status in statuses)


def _holds_credentials(result: ProofResult) -> bool:
    return any(s.label == "attack" and credential_fields(s.body_excerpt or "") for s in result.steps)


def _kind(expected: str, result: ProofResult) -> str:
    outcome = result.outcome
    if expected == "unknown":
        return "undeclared"
    if outcome == "skipped" or result.reason.startswith("invalid_oracle"):
        return "not_tested"
    if outcome in ("confirmed", "likely"):
        return "unexpected_access" if expected == "deny" else "as_declared"
    if outcome == "not_vulnerable" and _refused(result):
        return "as_declared" if expected == "deny" else "unexpected_denial"
    return "inconclusive"


def _expectation(
    policy: AccessPolicy | None, result: ProofResult, seats: dict[str, Actor]
) -> tuple[Expectation, str]:
    seat = _seat(result)
    actor = seats.get(seat) or Actor("anonymous" if seat == "anonymous" else "user", name=seat)
    method, path = _request(result)
    owner = None
    if result.test.test_id not in _FUNCTION_LEVEL and not actor.anonymous:
        owner = seats.get("secondary" if seat == "primary" else "primary")
    if policy is None:
        return Expectation("unknown", "none", "no declaration is active"), seat
    return decide(policy, method, path, actor, owner), seat


def judge(
    policy: AccessPolicy | None,
    number: int | None,
    results: list[ProofResult],
    seats: dict[str, Actor],
    routes: list[tuple[str, str]] | None = None,
) -> Judged:
    """``policy`` None: nothing is declared, every row is "undeclared" and no result changes."""
    out = Judged(results=[])
    for result in results:
        if result.test.test_id not in ACCESS_TESTS:
            out.results.append(result)
            continue
        expectation, seat = _expectation(policy, result, seats)
        kind = _kind(expectation.expected, result)
        method, path = _request(result)
        allowed = expectation.expected == "allow"
        # An allowed access is no finding, unless what came back held a credential.
        drop = allowed and kind in ("as_declared", "not_tested") and not _holds_credentials(result)
        drop = drop and result.outcome in ("confirmed", "likely", "informational")
        if not drop:
            out.results.append(result)
        if kind == "unexpected_access":
            result.test.description = (
                f"{result.test.description or result.test.title} The declaration (version {number}, rule "
                f"{expectation.rule_key}) says this should be refused."
            )
        statuses = [s.status for s in result.steps if s.label == "attack"]
        out.rows.append(
            {
                "kind": kind, "test_id": result.test.test_id, "method": method, "path": path, "actor": seat,
                "role": (seats.get(seat) or Actor("unknown")).role, "relation": expectation.relation,
                "expected": expectation.expected, "rule": expectation.rule_key, "why": expectation.why,
                "outcome": result.outcome, "status": statuses[-1] if statuses else None,
                "needs_review": kind == "unexpected_access" and result.outcome == "likely",
                "suppressed": drop, "refused": result.outcome == "not_vulnerable" and _refused(result),
            }
        )  # fmt: skip
    unmatched: list[str] = []
    if policy is not None:
        missing, unmatched = untested(policy, out.rows, routes or [], sorted(set(seats) - {"anonymous"}))
        out.rows += missing
    counts = dict.fromkeys(KINDS, 0)
    for row in out.rows:
        counts[row["kind"]] += 1
    out.summary = {
        "basis": "declared" if policy is not None else "inferred",
        "policy_number": number if policy is not None else None,
        "counts": counts,
        "suppressed": sum(1 for row in out.rows if row.get("suppressed")),
        "rules_matching_no_route": unmatched,
        "tenant_isolation": "not_tested: this version does not test tenants apart from each other",
    }
    return out
