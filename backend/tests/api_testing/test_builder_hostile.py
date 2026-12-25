"""Text from the target: what of it is stored, and what it can cost to read."""

from __future__ import annotations

import json
import time

import pytest

from engines.api_testing.builder import names
from engines.api_testing.builder.model import BodyShape, NotRunReason, Override
from engines.api_testing.builder.openapi import load_spec, parse_spec
from engines.api_testing.builder.recipe import Recipe
from engines.api_testing.builder.reject import named_fields, summary
from engines.api_testing.builder.repair import _may_add
from services.api_specs import find_specs, retarget_text
from tests.api_testing.builder_kit import shape

RECORD = {"name": "Alice Smith", "ssn": "123-45-6789", "address": "4 Elm Road"}


@pytest.mark.parametrize(
    "body",
    [
        {"existing": RECORD},
        {"success": False, "people": {"names": ["Alice Smith"]}},
        {"error": "conflict", "matches": ["Alice Smith"]},
        {"suggestions": ["Alice Smith"]},
    ],
)
def test_should_not_keep_another_records_data_from_a_rejection(body):
    assert "Alice" not in summary(json.dumps(body), [], {"title"})


def test_should_keep_no_message_from_json_it_cannot_read():
    text = json.dumps({"error": "x", "existing": RECORD})[:-1]
    assert summary(text, [], set()) == "" and summary("[" * 400_000, [], set()) == ""


def test_should_read_a_long_body_whole_before_keeping_anything():
    text = json.dumps({"padding": "Alice Smith " * 500, "detail": "title too short"})
    assert summary(text, [], {"title"}) == "title too short"


def test_should_still_read_field_errors_under_errors_or_for_fields_it_knows():
    under = json.dumps({"errors": {"colour": ["is required"]}})
    flat = json.dumps({"title": ["too short"]})
    assert named_fields(under, set()) == ["colour"] and "too short" in summary(flat, [], {"title"})
    bare = json.dumps({"colour": ["This field is required."]})
    assert named_fields(bare, set()) == ["colour"] and summary(bare, [], set()) == "colour"


def test_should_bound_what_a_repeated_long_default_costs():
    big = {"type": "string", "default": "x" * 200_000}
    ref = {"$ref": "#/components/schemas/Big"}
    schema = {"type": "object", "properties": {f"f{n}": ref for n in range(200)}}
    media = {"application/json": {"schema": schema}}
    doc = {
        "openapi": "3.0.0",
        "paths": {f"/a{n}": {"post": {"requestBody": {"content": media}}} for n in range(3)},
        "components": {"schemas": {"Big": big}},
    }
    assert sum(len(s.model_dump_json()) for s in parse_spec(doc)) < 10_000_000


def test_should_bound_long_names_repeated_across_operations():
    param = {"name": "n" * 200_000, "in": "query", "required": True, "schema": {"type": "string"}}
    doc = {"openapi": "3.0.0", "paths": {f"/a{n}": {"parameters": [param], "get": {}, "post": {}}
                                         for n in range(100)}}  # fmt: skip
    assert sum(len(s.model_dump_json()) for s in parse_spec(doc)) < 10_000_000


def body_of(properties, operations=1, **components):
    media = {"application/json": {"schema": {"type": "object", "properties": properties}}}
    paths = {f"/a{n}": {"post": {"requestBody": {"content": media}}} for n in range(operations)}
    return {"openapi": "3.0.0", "paths": paths, "components": {"schemas": components}}


@pytest.mark.parametrize("keyword", ["default", "example", "const", "enum"])
def test_should_bound_what_a_repeated_huge_integer_costs(keyword):
    number = 10**4000
    big = {"type": "integer", keyword: [number] if keyword == "enum" else number}
    ref = {"$ref": "#/components/schemas/Big"}
    shapes = parse_spec(body_of({f"p{n}": ref for n in range(4500)}, 3, Big=big))
    assert max(len(s.model_dump_json()) for s in shapes) <= 256 * 1024
    assert all(str(number) not in s.model_dump_json() for s in shapes)


def test_should_charge_an_ordinary_number_to_the_text_budget():
    doc = body_of({"a": {"type": "integer", "default": 7, "example": 2**62}})
    (built,) = parse_spec(doc)
    assert built.body.schema_["properties"]["a"] == {"type": "integer", "default": 7, "example": 2**62}


def test_should_block_an_operation_whose_shape_is_too_large_to_store():
    # Bounds are not text and properties are few nodes: no budget sees this one grow.
    field = {"type": "string", "minLength": 0, "maxLength": 900, "format": "hostname",
             "readOnly": False, "writeOnly": False, "nullable": False}  # fmt: skip
    (built,) = parse_spec(body_of({f"p{n}": field for n in range(5000)}))
    assert built.blocker is NotRunReason.UNSATISFIABLE_CONSTRAINT and built.body is None
    assert "too large" in built.notes[0]


def bomb(depth):
    lines = ["openapi: 3.0.0", "paths: {}", "a0: &a0 {" + ", ".join(f"k{n}: 1" for n in range(9)) + "}"]
    for level in range(1, depth):
        merged = ", ".join([f"*a{level - 1}"] * 9)
        lines.append(f"a{level}: &a{level} {{<<: [{merged}]}}")
    return "\n".join(lines) + "\n"


def test_should_refuse_a_merge_key_bomb_quickly(tmp_path):
    (tmp_path / "openapi.yaml").write_text(bomb(8))
    started = time.monotonic()
    assert load_spec(bomb(8)) is None
    assert retarget_text(bomb(8), "http://app:5000") is None
    assert find_specs(str(tmp_path)) == []
    assert time.monotonic() - started < 2


def test_should_still_read_an_ordinary_merge_key():
    text = "openapi: 3.0.0\nbase: &b {get: {}}\npaths:\n  /a:\n    <<: *b\n"
    assert load_spec(text)["paths"]["/a"] == {"get": {}}


@pytest.mark.parametrize("value", ["!!bool maybe", "!!int ''", "!!float ''", "!!timestamp x"])
def test_should_return_nothing_for_text_the_loader_chokes_on(value):
    assert load_spec(f"openapi: 3.0.0\npaths: {{}}\nx: {value}\n") is None


@pytest.mark.parametrize("name", ["superUser", "isSuperUser", "access_level", "accessLevel", "groups",
                                  "scopes", "oauth_scope"])  # fmt: skip
def test_should_treat_as_a_privilege(name):
    assert names.is_privilege(name)


@pytest.mark.parametrize(
    "name", ["force", "purge", "delete_all", "deleteAll", "cascade", "confirm", "forceDelete", "dry.reset"]
)
def test_should_not_add_a_field_an_error_names_that_would_do_something(name):
    recipe = Recipe(shape("POST", "/api/things", {"title": {"type": "string"}}))
    assert not _may_add(recipe, name)
    assert _may_add(recipe, "colour") and _may_add(recipe, "description")


def test_should_let_the_users_example_give_the_structure():
    from engines.api_testing.builder.catalog import Catalog

    spec = shape("POST", "/api/notes", {"title": {"type": "string"}, "legacy": {"type": "string"}},
                 ["title", "legacy"])  # fmt: skip
    override = Override(method="POST", template="/api/notes", body={"title": "mine"})
    catalog = Catalog("http://app.test", [spec], overrides={("POST", "/api/notes"): override})
    first, second = catalog.candidates("POST", "/api/notes")
    assert list(first.body.schema_["properties"]) == ["title"] and second.body.schema_ == spec.body.schema_
    assert isinstance(first.body, BodyShape)


def test_should_not_keep_a_huge_type_list_once_per_reference():
    from engines.api_testing.builder.normalise import Expander

    shared = {"type": ["string"] * 200_000}
    doc = {"components": {"schemas": {"S": shared}}}
    schema = {
        "type": "object",
        "properties": {f"p{i}": {"$ref": "#/components/schemas/S"} for i in range(50)},
    }
    out = Expander(doc).schema(schema, 0, ())
    kept = [p["type"] for p in out["properties"].values()]
    assert all(t == ["string"] for t in kept) and all(t is not shared["type"] for t in kept)
