"""What the declaration refuses that no test tried. Judging only what ran would hide what never ran."""

from __future__ import annotations

from typing import Any

from engines.api_testing.expected.decide import Actor, decide, find_rule
from engines.api_testing.expected.model import AccessPolicy, Rule

# Methods for which an access test exists at all.
_TESTED_METHODS = {
    "GET": "read",
    "PUT": "update",
    "PATCH": "update",
    "DELETE": "delete",
    "POST": "form write",
}


def _refuses_someone(policy: AccessPolicy, rule: Rule) -> bool:
    owner = Actor("__owner__", "a", "owner")
    roles = [r.name for r in policy.roles] or ["user"]
    actors = [Actor("anonymous")] + [Actor(role, "a", "me") for role in roles]
    return any(decide(policy, rule.method, rule.path, actor, owner).expected == "deny" for actor in actors)


def _why(rule: Rule, routes: list[tuple[str, str]], users: list[str]) -> str:
    if len(users) < 2:
        return "no test ran: two signed-in test users are needed"
    if rule.path.endswith("/**"):
        return "no test ran on a route under this prefix"
    if "{" not in rule.path and rule.method != "GET":
        return "no test ran: no access test exists for a write that names no object"
    known = any(find_rule(_only(rule), method, path) for method, path in routes)
    return "no test ran on this route" if known else "no test ran: the route is not among the known routes"


def _only(rule: Rule) -> AccessPolicy:
    return AccessPolicy.model_construct(
        rules=[rule], roles=[], tenancy="single", default_audience="unspecified"
    )


def untested(
    policy: AccessPolicy, rows: list[dict[str, Any]], routes: list[tuple[str, str]], users: list[str]
) -> tuple[list[dict[str, Any]], list[str]]:
    """``(not_tested rows, rules matching no known route)`` for rules that refuse someone."""
    judged = {row["rule"] for row in rows}  # a test that was tried and did not decide has its own row
    missing, unmatched = [], []
    for rule in policy.rules:
        if routes and not any(find_rule(_only(rule), method, path) for method, path in routes):
            unmatched.append(rule.label)
        if rule.label in judged or not _refuses_someone(policy, rule):
            continue
        missing.append(
            {
                "kind": "not_tested", "test_id": None, "method": rule.method, "path": rule.path, "actor": None,
                "role": None, "relation": None, "expected": "deny", "rule": rule.label,
                "why": _why(rule, routes, users), "outcome": None, "status": None, "needs_review": False,
                "suppressed": False,
            }
        )  # fmt: skip
    return missing, unmatched
