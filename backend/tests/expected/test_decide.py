"""The expected-access decision (ADR-024): who should be able to reach what."""

import pytest
from pydantic import ValidationError

from engines.api_testing.expected import AccessPolicy, Actor, decide


def _policy(**over):
    doc = {
        "version": 1,
        "tenancy": "single",
        "default_audience": "unspecified",
        "roles": [
            {"name": "user"},
            {"name": "support", "inherits": ["user"]},
            {"name": "admin", "inherits": ["support"], "any_object": "all_tenants"},
        ],
        "rules": [],
    }
    doc.update(over)
    return AccessPolicy.model_validate(doc)


def _rule(audience, method="GET", path="/api/orders/{id}", **more):
    return {"method": method, "path": path, "audience": audience, **more}


USER, ANON = Actor("user"), Actor("anonymous")

TABLE = [
    ("public", "anonymous", "allow"), ("public", "self", "allow"), ("public", "same_tenant", "allow"),
    ("public", "other_tenant", "allow"),
    ("signed_in", "anonymous", "deny"), ("signed_in", "self", "allow"), ("signed_in", "same_tenant", "allow"),
    ("signed_in", "other_tenant", "allow"),
    ("tenant", "anonymous", "deny"), ("tenant", "self", "allow"), ("tenant", "same_tenant", "allow"),
    ("tenant", "other_tenant", "deny"),
    ("owner", "anonymous", "deny"), ("owner", "self", "allow"), ("owner", "same_tenant", "deny"),
    ("owner", "other_tenant", "deny"),
    ("unspecified", "anonymous", "unknown"), ("unspecified", "self", "unknown"),
    ("unspecified", "same_tenant", "unknown"), ("unspecified", "other_tenant", "unknown"),
]  # fmt: skip


@pytest.mark.parametrize(("audience", "relation", "expected"), TABLE)
def test_should_follow_the_audience_table(audience, relation, expected):
    policy = _policy(tenancy="multi", rules=[_rule(audience)])
    actor = ANON if relation == "anonymous" else Actor("user", tenant="a")
    owner = {
        "self": actor,
        "same_tenant": Actor("user", "a", "bob"),
        "other_tenant": Actor("user", "b", "bob"),
    }
    got = decide(policy, "GET", "/api/orders/7", actor, owner.get(relation))
    assert got.expected == expected


def test_should_allow_a_listed_role_and_refuse_the_others():
    policy = _policy(rules=[_rule("roles", path="/api/payroll", roles=["support"])])
    assert decide(policy, "GET", "/api/payroll", Actor("support")).expected == "allow"
    assert decide(policy, "GET", "/api/payroll", Actor("admin")).expected == "allow"  # inherits support
    assert decide(policy, "GET", "/api/payroll", USER).expected == "deny"
    assert decide(policy, "GET", "/api/payroll", ANON).expected == "deny"


def test_should_let_an_override_win_and_deny_beat_allow_at_equal_distance():
    rule = _rule("owner", role_overrides={"support": "allow", "user": "deny"})
    policy = _policy(rules=[rule])
    other = Actor("user", name="bob")
    assert decide(policy, "GET", "/api/orders/1", Actor("support"), other).expected == "allow"
    assert decide(policy, "GET", "/api/orders/1", USER, USER).expected == "deny"  # own role, nearest
    both = _policy(
        roles=[{"name": "a"}, {"name": "b"}, {"name": "c", "inherits": ["a", "b"]}],
        rules=[_rule("owner", role_overrides={"a": "allow", "b": "deny"})],
    )
    assert decide(both, "GET", "/api/orders/1", Actor("c"), other).expected == "deny"


def test_should_let_any_object_read_but_never_write_or_call_functions():
    policy = _policy(
        rules=[_rule("owner"), _rule("owner", method="PUT"), _rule("roles", path="/x", roles=["user"])]
    )
    admin, other = Actor("admin"), Actor("user", name="bob")
    assert decide(policy, "GET", "/api/orders/1", admin, other).expected == "allow"
    assert decide(policy, "PUT", "/api/orders/1", admin, other).expected == "deny"
    # /x lists "user", which admin inherits; any_object plays no part in a function-level decision
    assert decide(policy, "GET", "/x", Actor("admin")).expected == "allow"


def test_should_prefer_the_literal_path_then_the_template_then_the_longest_prefix():
    policy = _policy(
        default_audience="owner",
        rules=[
            _rule("public", path="/api/orders/latest"),
            _rule("signed_in", path="/api/orders/{orderId}"),
            _rule("owner", path="/api/**"),
            _rule("public", path="/api/docs/**"),
        ],
    )
    other = Actor("user", name="bob")
    assert decide(policy, "GET", "/api/orders/latest", ANON).rule_key == "GET /api/orders/latest"
    assert decide(policy, "GET", "/api/orders/{id}", USER, other).expected == "allow"
    assert decide(policy, "GET", "/api/docs/a/b", ANON).expected == "allow"
    assert decide(policy, "GET", "/api/users/3", USER, other).expected == "deny"
    assert decide(policy, "GET", "/elsewhere/3", USER, other).rule_key == "default"


def test_should_never_apply_a_get_rule_to_a_write():
    policy = _policy(rules=[_rule("public")])
    assert decide(policy, "DELETE", "/api/orders/1", ANON).expected == "unknown"


def test_should_not_decide_in_multi_tenancy_when_a_tenant_is_missing():
    policy = _policy(tenancy="multi", rules=[_rule("tenant")])
    got = decide(policy, "GET", "/api/orders/1", Actor("user"), Actor("user", "a", "bob"))
    assert got.expected == "unknown"
    assert "tenant" in got.why


def test_should_give_an_undeclared_role_no_privileges():
    policy = _policy(rules=[_rule("roles", path="/api/payroll", roles=["support"])])
    assert decide(policy, "GET", "/api/payroll", Actor("ghost")).expected == "deny"


def test_should_treat_shared_when_as_signed_in_only_when_the_field_matches():
    rule = _rule("owner", shared_when={"field": "public", "equals": True})
    policy = _policy(rules=[rule])
    other = Actor("user", name="bob")
    assert decide(policy, "GET", "/api/orders/1", USER, other, {"public": True}).expected == "allow"
    assert decide(policy, "GET", "/api/orders/1", USER, other, {"public": False}).expected == "deny"
    assert decide(policy, "GET", "/api/orders/1", ANON, other, {"public": True}).expected == "deny"


BAD = [
    {"roles": [{"name": "anonymous"}]},
    {"roles": [{"name": "a", "inherits": ["nobody"]}]},
    {"roles": [{"name": "a", "inherits": ["b"]}, {"name": "b", "inherits": ["a"]}]},
    {"rules": [_rule("roles")]},
    {"rules": [_rule("owner", roles=["user"])]},
    {"rules": [_rule("owner"), _rule("public", path="/api/orders/{orderId}")]},
    {"rules": [_rule("owner", method="PUT", shared_when={"field": "x", "equals": 1})]},
    {"rules": [_rule("owner", path="no-slash")]},
    {"rules": [_rule("owner", path="/a/**/b")]},
    {"rules": [_rule("owner", role_overrides={"nobody": "allow"})]},
    {"default_audience": "public"},
    {"surprise": 1},
]


@pytest.mark.parametrize("change", BAD)
def test_should_reject_a_document_that_cannot_be_applied(change):
    with pytest.raises(ValidationError):
        _policy(**change)
