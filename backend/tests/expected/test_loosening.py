"""Which changes to a declaration let more people in (ADR-024): these need a second person."""

from engines.api_testing.expected import AccessPolicy, loosens

BASE = {
    "version": 1,
    "tenancy": "multi",
    "default_audience": "owner",
    "roles": [{"name": "user"}, {"name": "admin"}],
    "rules": [{"method": "GET", "path": "/api/orders/{id}", "audience": "owner"}],
}


def _with(**over):
    return AccessPolicy.model_validate({**BASE, **over})


def _rule(**over):
    return [{**BASE["rules"][0], **over}]


def test_should_find_nothing_when_nothing_changed():
    assert loosens(_with(), _with()) == []


def test_should_find_nothing_when_a_rule_gets_stricter():
    assert loosens(_with(rules=_rule(audience="signed_in")), _with()) == []


def test_should_name_a_route_that_more_people_may_now_reach():
    found = loosens(_with(), _with(rules=_rule(audience="signed_in")))
    assert any("GET /api/orders/{id}" in line for line in found)


def test_should_count_deny_to_unknown_as_loosening():
    assert loosens(_with(), _with(rules=_rule(audience="unspecified")))


def test_should_count_a_removed_rule_falling_to_a_looser_default():
    old = _with(default_audience="unspecified", rules=_rule(audience="owner"))
    assert loosens(old, _with(default_audience="unspecified", rules=[]))


def test_should_count_any_new_or_changed_shared_when():
    assert loosens(_with(), _with(rules=_rule(shared_when={"field": "public", "equals": True})))


def test_should_count_a_role_that_may_read_more_objects():
    new = _with(roles=[{"name": "user"}, {"name": "admin", "any_object": "same_tenant"}])
    assert any("admin" in line for line in loosens(_with(), new))


def test_should_count_a_new_inheritance_edge():
    new = _with(roles=[{"name": "user"}, {"name": "admin", "inherits": ["user"]}])
    assert loosens(_with(), new)


def test_should_count_multi_to_single_tenancy():
    assert loosens(_with(), _with(tenancy="single"))


def test_should_compare_a_first_declaration_with_nothing_declared():
    assert loosens(None, _with(rules=_rule(audience="public")))
    assert loosens(None, _with()) == []
