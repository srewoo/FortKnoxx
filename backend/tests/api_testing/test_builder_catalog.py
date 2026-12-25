"""One view over every source of shapes, and which routes get a built request at all."""

from __future__ import annotations

import pytest

from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.model import BodyShape, OperationShape, Override, ParamShape, Source
from engines.api_testing.builder.safety import has_side_effect, refuses_target

BASE = "http://app.test/v1"


def shape(source=Source.SPEC, method="POST", template="/api/a", examples=(), **properties):
    body = BodyShape(content_type="application/json", examples=list(examples),
                     schema_={"type": "object", "properties": properties or {"n": {"type": "string"}}})  # fmt: skip
    return OperationShape(method=method, template=template, source=source, body=body)


def test_should_order_sources_by_trust_and_take_only_examples_from_lower_ones():
    catalog = Catalog(BASE, [shape(Source.SEED), shape(Source.OBSERVED, examples=[{"n": "x"}]),
                             shape(Source.SPEC, m={"type": "integer"})])  # fmt: skip
    found = catalog.candidates("POST", "/api/a")
    assert [s.source for s in found] == [Source.SPEC, Source.SEED, Source.OBSERVED]
    assert list(found[0].body.schema_["properties"]) == ["m"]
    assert found[0].body.examples == [{"n": "x"}]


def test_should_treat_parameter_names_as_the_same_route():
    catalog = Catalog(BASE, [shape(method="PUT", template="/api/a/{a_id}")])
    assert catalog.candidates("PUT", "/api/a/{id}")


def test_should_make_a_shape_from_an_override_when_nothing_else_describes_the_route():
    override = Override(method="POST", template="/api/z", body={"qty": 2})
    (found,) = Catalog(BASE, [], overrides={("POST", "/api/z"): override}).candidates("POST", "/api/z")
    assert found.source is Source.OVERRIDE and found.body.schema_["properties"] == {
        "qty": {"type": "integer"}
    }


@pytest.mark.parametrize(
    ("url", "template", "values"),
    [
        ("http://app.test/v1/api/a", "/api/a", {}),
        ("http://app.test/v1/api/a/7", "/api/a/{id}", {"id": "7"}),
        ("http://app.test/v1/api/a/new", "/api/a/new", {}),
        ("http://app.test/v1/api/a/x%20y", "/api/a/{id}", {"id": "x y"}),
        ("http://app.test/v1/api/a/{id}/b", "/api/a/{id}/b", {}),
        ("http://app.test/v1/api/other/9", "/api/other/{id}", {"id": "9"}),
        ("http://app.test/v1/nothing", "/nothing", {}),
    ],
)
def test_should_find_the_route_of_an_address(url, template, values):
    routes = [("GET", "/api/a"), ("GET", "/api/a/{id}"), ("GET", "/api/a/new"), ("POST", "/api/a/{id}/b"),
              ("DELETE", "/api/other/{id}")]  # fmt: skip
    assert Catalog(BASE, [], routes=routes).locate(url) == (template, values)


@pytest.mark.parametrize("environment", ["production", "PRODUCTION", None, "", "prod", "live", "qa"])
def test_should_refuse_every_target_not_labelled_as_safe(environment):
    assert refuses_target(environment)


@pytest.mark.parametrize("environment", ["development", "staging", "Staging"])
def test_should_allow_a_labelled_non_production_target(environment):
    assert not refuses_target(environment)


@pytest.mark.parametrize(
    ("template", "fields", "expected"),
    [
        ("/api/orders", ["qty"], True),
        ("/api/a/{id}/reset", [], True),
        ("/api/a", ["email"], True),
        ("/api/a", ["settings.notify"], True),
        ("/users/register", [], True),
        ("/api/projects/{id}/tasks", ["title", "priority"], False),
    ],
)
def test_should_recognise_a_route_that_does_something(template, fields, expected):
    nested: dict = {"type": "object", "properties": {}}
    for name in fields:
        first, _, rest = name.partition(".")
        sub = {"type": "object", "properties": {rest: {}}} if rest else {}
        nested["properties"][first] = sub
    body = BodyShape(content_type="application/json", schema_=nested)
    described = OperationShape(method="POST", template=template, body=body, source=Source.SPEC,
                               params=[ParamShape(name="q", location="query")])  # fmt: skip
    assert has_side_effect(template, [described]) is expected
