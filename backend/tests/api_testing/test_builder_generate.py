"""One instance per request: required fields first, each value from the most trusted place."""

from __future__ import annotations

import pytest

from engines.api_testing.builder import NotRun, NotRunReason, OperationShape, Source, ValueSource
from engines.api_testing.builder.generate import Inputs, Instance, generate

REF = "#/x"


def shape(properties=None, required=(), method="POST", template="/a", params=(), **body):
    content = {"content_type": "application/json", "schema_": {"type": "object", **body}}
    if properties is not None:
        content["schema_"] |= {"properties": properties, "required": list(required)}
    return OperationShape(
        method=method, template=template, source=Source.SPEC, params=list(params), body=content
    )


def built(*args, inputs=None, **kwargs) -> Instance:
    result = generate(shape(*args, **kwargs), inputs or Inputs())
    assert isinstance(result, Instance), result
    return result


def refused(*args, inputs=None, **kwargs) -> NotRun:
    result = generate(shape(*args, **kwargs), inputs or Inputs())
    assert isinstance(result, NotRun), result
    return result


S = {"type": "string"}
N = {"type": "integer"}


def test_required_fields_only_then_every_field():
    props = {"a": S, "b": S}
    assert list(built(props, ["a"]).body) == ["a"]
    assert list(built(props, ["a"], inputs=Inputs(wanted=frozenset({"b"}))).body) == ["a", "b"]
    assert list(built(props, ["a"], inputs=Inputs(every_field=True)).body) == ["a", "b"]


@pytest.mark.parametrize(
    ("schema", "inputs", "value", "source"),
    [
        ({**S, "example": "e"}, Inputs(current={"f": "c"}, override={"f": "o"}), "c", ValueSource.CURRENT),
        ({**S, "example": "e"}, Inputs(override={"f": "o"}), "o", ValueSource.OVERRIDE),
        ({**S, "const": "k", "example": "e"}, Inputs(), "k", ValueSource.CONST),
        ({**S, "example": "e", "default": "d"}, Inputs(), "e", ValueSource.EXAMPLE),
        ({**S, "default": "d", "enum": ["z", "d"]}, Inputs(), "d", ValueSource.DEFAULT),
        ({**S, "enum": ["z", "y"]}, Inputs(), "z", ValueSource.ENUM),
        ({**N, "example": "not a number"}, Inputs(), 1, ValueSource.SYNTHESISED),
        ({**S}, Inputs(current={"f": None}, override={"f": "o"}), "o", ValueSource.OVERRIDE),
    ],
)
def test_where_a_value_comes_from(schema, inputs, value, source):
    made = built({"f": schema}, ["f"], inputs=inputs)
    assert made.body["f"] == value and made.value_sources["f"] is source


def test_a_whole_body_example_supplies_single_fields():
    content = {"type": "object", "properties": {"t": S, "bookId": N}, "required": ["t", "bookId"]}
    op = OperationShape(
        method="POST", template="/a", source=Source.SPEC,
        body={"content_type": "application/json", "schema_": content, "examples": [{"t": "hi", "bookId": 7}]},
    )  # fmt: skip
    missing = generate(op, Inputs())
    assert missing.reason is NotRunReason.UNRESOLVED_DEPENDENCY and missing.fields == ["bookId"]


@pytest.mark.parametrize("extra", [{}, {"example": 1}, {"default": 1}, {"enum": [1]}, {"const": 1}])
def test_a_reference_is_never_taken_from_the_description(extra):
    result = refused({"bookId": {**N, **extra}}, ["bookId"])
    assert result.reason is NotRunReason.UNRESOLVED_DEPENDENCY and result.fields == ["bookId"]
    assert built({"bookId": {**N, **extra}, "t": S}, ["t"], inputs=Inputs(every_field=True)).body.keys() == {
        "t"
    }


@pytest.mark.parametrize(
    ("inputs", "value"),
    [
        (Inputs(references={"bookId": "12"}), 12),
        (Inputs(override={"bookId": 3}), 3),
        (Inputs(current={"bookId": 4}), 4),
    ],
)
def test_a_reference_comes_from_an_object_or_an_override(inputs, value):
    assert built({"bookId": N}, ["bookId"], inputs=inputs).body == {"bookId": value}


def test_every_missing_reference_is_named_at_any_depth():
    line = {"type": "object", "properties": {"productId": N}, "required": ["productId"]}
    props = {"lines": {"type": "array", "items": line}, "tagIds": {"type": "array", "items": N}}
    result = refused(props, ["lines", "tagIds"])
    assert result.fields == ["lines.productId", "tagIds"]
    made = built(props, ["lines", "tagIds"], inputs=Inputs(references={"lines.productId": 2, "tagIds": 9}))
    assert made.body == {"lines": [{"productId": 2}], "tagIds": [9]}


@pytest.mark.parametrize("name", ["role", "isAdmin"])
def test_privileged_fields_are_never_made_up(name):
    schema = {**S, "default": "admin", "enum": ["admin"]}
    assert built({name: schema, "t": S}, ["t"], inputs=Inputs(every_field=True)).body.keys() == {"t"}
    assert refused({name: schema}, [name]).reason is NotRunReason.UNSATISFIABLE_CONSTRAINT
    assert refused({name: schema}, [name], inputs=Inputs(current={name: "admin"})).fields == [name]
    assert built({name: S}, [name], inputs=Inputs(override={name: "member"})).body == {name: "member"}


def test_method_override_is_never_sent():
    inputs = Inputs(override={"_method": "DELETE", "t": "x"}, every_field=True)
    assert built({"_method": S, "t": S}, ["t"], inputs=inputs).body == {"t": "x"}


def test_ownership_and_server_fields_are_left_out():
    props = {"UserId": N, "createdAt": S, "updated_at": S, "version": N, "id": N, "t": S}
    assert built(props, ["t"], inputs=Inputs(every_field=True)).body.keys() == {"t"}
    assert built(props, ["t", "UserId"]).body.keys() == {"t"}


def test_an_owner_wrapper_object_is_a_normal_field():
    user = {"type": "object", "properties": {"nick": S}, "required": ["nick"]}
    assert built({"user": user}, ["user"]).body["user"].keys() == {"nick"}


def test_put_keeps_what_the_object_holds():
    current = {"a": "1", "b": "2", "id": 5, "UserId": 3, "extra": "x"}
    made = built(
        {"a": S, "b": S, "c": S, "id": N, "UserId": N}, ["a"], method="PUT", inputs=Inputs(current=current)
    )
    assert made.body == {"a": "1", "b": "2"}


def test_nested_objects_branches_and_nullable_types():
    colour = {"type": "object", "properties": {"c": {**S, "enum": ["red"]}}, "required": ["c"]}
    props = {"s": {"anyOf": [{"type": "null"}, colour]}, "n": {"type": ["null", "integer"]}}
    assert built(props, ["s", "n"]).body == {"s": {"c": "red"}, "n": 1}


def test_arrays_are_small():
    assert built({"a": {"type": "array", "items": S, "minItems": 2}}, ["a"]).body["a"].__len__() == 2
    assert len(built({"a": {"type": "array", "items": S}}, ["a"]).body["a"]) == 1
    big = refused({"a": {"type": "array", "items": S, "minItems": 50}}, ["a"])
    assert big.reason is NotRunReason.UNSATISFIABLE_CONSTRAINT


def test_a_required_part_that_was_cut_or_is_too_deep_is_not_built():
    assert refused({"a": {"x-fkx-cut": True}}, ["a"]).fields == ["a"]
    assert built({"a": {"x-fkx-cut": True}, "t": S}, ["t"], inputs=Inputs(every_field=True)).body.keys() == {
        "t"
    }
    node: dict = dict(S)
    for _ in range(10):
        node = {"type": "object", "properties": {"a": node}, "required": ["a"]}
    assert refused({"a": node}, ["a"]).reason is NotRunReason.UNSATISFIABLE_CONSTRAINT


def test_too_many_required_properties():
    props = {f"p{n}": S for n in range(101)}
    assert refused(props, list(props)).reason is NotRunReason.UNSATISFIABLE_CONSTRAINT


def test_path_parameters_are_references_and_queries_are_made_up_only_when_required():
    params = [
        {"name": "oid", "location": "path", "required": True, "schema_": N, "example": 1},
        {"name": "reason", "location": "query", "required": True, "schema_": S},
        {"name": "page", "location": "query", "schema_": N},
        {"name": "ownerId", "location": "query", "required": True, "schema_": N},
    ]
    result = refused(method="DELETE", template="/o/{oid}", params=params)
    assert result.reason is NotRunReason.UNRESOLVED_DEPENDENCY and result.fields == ["oid", "ownerId"]
    made = built(
        method="DELETE", template="/o/{oid}", params=params,
        inputs=Inputs(param_references={"oid": "8", "ownerId": 2}),
    )  # fmt: skip
    assert made.path == {"oid": 8} and made.query.keys() == {"reason", "ownerId"}
    assert made.value_sources["path:oid"] is ValueSource.REFERENCE


def test_a_blocked_shape_stays_blocked():
    op = OperationShape(
        method="POST", template="/a", source=Source.SPEC,
        blocker=NotRunReason.UNSUPPORTED_PARAMETER, blocker_fields=["X-Tenant"],
    )  # fmt: skip
    result = generate(op, Inputs())
    assert (result.reason, result.fields, result.source) == (op.blocker, ["X-Tenant"], Source.SPEC)


def test_no_body_declared():
    made = generate(OperationShape(method="POST", template="/a", source=Source.SPEC), Inputs())
    assert made.has_body is False and made.body is None


def test_the_objects_own_id_never_fills_a_parents_place():
    params = [{"name": n, "location": "path", "required": True, "schema_": S} for n in ("id", "task_id")]
    template = "/projects/{id}/tasks/{task_id}"
    result = refused(method="DELETE", template=template, params=params, inputs=Inputs(current={"id": "77"}))
    assert result.fields == ["id", "task_id"]
    inputs = Inputs(current={"id": "77", "task_id": "77"}, param_references={"id": "3"})
    assert built(method="DELETE", template=template, params=params, inputs=inputs).path == {
        "id": "3",
        "task_id": "77",
    }


def test_the_resolvers_id_wins_over_what_an_object_holds():
    params = [{"name": "id", "location": "path", "required": True, "schema_": S}]
    inputs = Inputs(current={"id": "1"}, param_references={"id": "2"})
    assert built(method="PUT", template="/a/{id}", params=params, inputs=inputs).path == {"id": "2"}
