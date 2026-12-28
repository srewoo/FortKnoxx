"""What a declaration does to a test's result (ADR-024). It never turns a failed attack into a finding."""

from __future__ import annotations

import pytest

from engines.api_testing.evidence import Step
from engines.api_testing.expected import AccessPolicy, Actor
from engines.api_testing.expected.judge import judge
from engines.api_testing.identities import Exchange
from engines.api_testing.proof import ProofResult, ProofTest

SEATS = {
    "primary": Actor("user", name="primary"),
    "secondary": Actor("user", name="secondary"),
    "admin": Actor("admin", name="admin"),
    "anonymous": Actor("anonymous", name="anonymous"),
}


async def _phase():  # never called: the judge reads results, it runs nothing
    raise AssertionError


def _step(label, identity, status, body="{}"):
    return Step(label, identity, Exchange("GET", "http://t/x"), status, {}, body, "0")


def result(test_id="FK-BL001", outcome="confirmed", *, target="/api/orders/{id}", who="secondary", status=200,
           body="{}", reason="oracle passed 2/2", method=None):  # fmt: skip
    test = ProofTest(test_id, "t", "CWE-639", "high", target, _phase, _phase, _phase, method=method)
    steps = [
        _step("baseline", "primary", 200),
        _step("attack", who, status, body),
        _step("attack", who, status, body),
    ]
    return ProofResult(test, outcome, reason, steps)


def policy(audience="owner", method="GET", path="/api/orders/{id}", **more):
    roles = [{"name": "user"}, {"name": "admin", "any_object": "all_tenants"}]
    rule = {"method": method, "path": path, "audience": audience, **more}
    return AccessPolicy.model_validate({"roles": roles, "rules": [rule]})


def kinds(judged):
    """Of the tests that ran; rows for rules no test reached are asserted on their own."""
    return [row["kind"] for row in judged.rows if row["test_id"]]


def test_should_change_nothing_and_call_every_row_undeclared_without_a_declaration():
    proven = result()
    judged = judge(None, None, [proven], SEATS)
    assert judged.results == [proven] and kinds(judged) == ["undeclared"]
    assert judged.summary["basis"] == "inferred" and judged.summary["policy_number"] is None


def test_should_keep_a_proven_access_the_declaration_refuses_and_name_the_rule():
    judged = judge(policy("owner"), 3, [result()], SEATS)
    assert kinds(judged) == ["unexpected_access"]
    assert len(judged.results) == 1
    assert "GET /api/orders/{id}" in judged.results[0].test.description
    assert "version 3" in judged.results[0].test.description
    assert judged.summary["basis"] == "declared" and judged.summary["policy_number"] == 3


def test_should_keep_a_likely_access_as_likely():
    judged = judge(policy("owner"), 1, [result(outcome="likely")], SEATS)
    assert kinds(judged) == ["unexpected_access"]
    assert judged.results[0].outcome == "likely" and judged.rows[0]["needs_review"] is True


def test_should_drop_an_access_the_declaration_allows_and_list_it():
    judged = judge(policy("signed_in"), 1, [result()], SEATS)
    assert judged.results == []
    assert kinds(judged) == ["as_declared"] and judged.rows[0]["suppressed"] is True
    assert judged.rows[0]["rule"] == "GET /api/orders/{id}"


def test_should_keep_an_allowed_access_whose_response_holds_credentials():
    leaky = result(body='{"id": 1, "password": "hunter2"}')
    judged = judge(policy("signed_in"), 1, [leaky], SEATS)
    assert judged.results == [leaky]
    assert judged.rows[0]["kind"] == "as_declared" and judged.rows[0]["suppressed"] is False


def test_should_call_a_refusal_as_declared_only_when_the_target_really_refused():
    refused = result(outcome="not_vulnerable", status=403, reason="oracle never passed")
    quiet = result(outcome="not_vulnerable", status=200, reason="oracle never passed")
    judged = judge(policy("owner"), 1, [refused, quiet], SEATS)
    assert kinds(judged) == ["as_declared", "inconclusive"]


def test_should_report_a_refusal_of_something_declared_allowed():
    refused = result(outcome="not_vulnerable", status=404, reason="oracle never passed")
    judged = judge(policy("signed_in"), 1, [refused], SEATS)
    assert kinds(judged) == ["unexpected_denial"] and judged.results == [refused]


@pytest.mark.parametrize("outcome", ["skipped", "inconclusive"])
def test_should_never_read_a_test_that_did_not_decide_as_refused(outcome):
    judged = judge(policy("owner"), 1, [result(outcome=outcome, status=403, reason="x")], SEATS)
    assert kinds(judged) == ["not_tested" if outcome == "skipped" else "inconclusive"]


def test_should_not_count_an_attack_that_never_ran_as_observed_access():
    open_control = result(
        outcome="informational", reason="invalid_oracle: oracle passed on the negative control"
    )
    assert kinds(judge(policy("owner"), 1, [open_control], SEATS)) == ["not_tested"]
    allowed = judge(policy("signed_in"), 1, [open_control], SEATS)
    assert kinds(allowed) == ["not_tested"] and allowed.results == []


def test_should_leave_a_finding_that_is_not_an_access_test_alone():
    # "POST is allowed for this role" must not delete a privilege-escalation finding.
    escalation = result("FK-MA002", target="/api/orders", method="POST")
    judged = judge(policy("signed_in", method="POST", path="/api/orders"), 1, [escalation], SEATS)
    assert judged.results == [escalation] and kinds(judged) == []


def test_should_decide_an_anonymous_read_by_who_sent_it():
    anon = result("FK-BL011", who="anonymous")
    assert kinds(judge(policy("signed_in"), 1, [anon], SEATS)) == ["unexpected_access"]
    assert judge(policy("public"), 1, [anon], SEATS).results == []


def test_should_decide_a_function_by_role_and_not_by_ownership():
    payroll = result("FK-BL010", target="/api/payroll")
    judged = judge(policy("roles", path="/api/payroll", roles=["admin"]), 1, [payroll], SEATS)
    assert kinds(judged) == ["unexpected_access"] and judged.rows[0]["relation"] == "self"


def test_should_call_a_route_without_a_rule_undeclared_and_leave_it_as_it_is():
    elsewhere = result(target="/api/notes/{id}")
    judged = judge(policy("signed_in"), 1, [elsewhere], SEATS)
    assert judged.results == [elsewhere] and kinds(judged) == ["undeclared"]


def test_should_list_a_refusal_rule_that_no_test_reached():
    judged = judge(
        policy("owner", method="DELETE"), 1, [result()], SEATS, routes=[("DELETE", "/api/orders/{id}")]
    )
    missing = [row for row in judged.rows if row["kind"] == "not_tested"]
    assert [row["rule"] for row in missing] == ["DELETE /api/orders/{id}"]
    assert "no test" in missing[0]["why"]


def test_should_list_a_rule_that_matches_no_known_route():
    judged = judge(policy("owner", path="/api/gone/{id}"), 1, [], SEATS, routes=[("GET", "/api/orders/{id}")])
    assert judged.summary["rules_matching_no_route"] == ["GET /api/gone/{id}"]


def test_should_count_every_kind_including_zero_unexpected():
    judged = judge(policy("signed_in"), 1, [result()], SEATS)
    assert judged.summary["counts"]["unexpected_access"] == 0
    assert judged.summary["counts"]["as_declared"] == 1
