"""What an update changes: something harmless that the owner can see."""

from __future__ import annotations

import pytest

from engines.api_testing.builder import Change, NotRun, NotRunReason, OperationShape, Source
from engines.api_testing.builder.mutation import select_change

S = {"type": "string"}


def pick(properties, current=None, **kwargs):
    body = {"content_type": "application/json", "schema_": {"type": "object", "properties": properties}}
    shape = OperationShape(method="PATCH", template="/a/{id}", source=Source.SPEC, body=body)
    return select_change(shape, current, **kwargs)


def test_a_free_string_takes_a_marker():
    change = pick({"n": {"type": "integer"}, "note": {"anyOf": [S, {"type": "null"}]}}, {"n": 1})
    assert list(change.values) == ["note"] and change.values["note"] == change.marker


@pytest.mark.parametrize(
    "name",
    ["id", "userId", "UserId", "role", "isAdmin", "email", "username", "password", "apiKey", "secret",
     "token", "createdAt", "_method", "isActive", "deleted"],
)  # fmt: skip
def test_protected_fields_are_left_alone(name):
    result = pick({name: S})
    assert isinstance(result, NotRun) and result.reason is NotRunReason.NO_MUTABLE_FIELD


@pytest.mark.parametrize(
    "schema",
    [{**S, "enum": ["a", "b"]}, {**S, "format": "date"}, {**S, "maxLength": 8}, {**S, "writeOnly": True}],
)
def test_strings_that_cannot_hold_a_marker(schema):
    result = pick({"f": schema})
    assert isinstance(result, NotRun)


@pytest.mark.parametrize(
    ("schema", "current", "expected"),
    [
        ({**S, "enum": ["a", "b"]}, "a", "b"),
        ({"type": "integer"}, 4, 5),
        ({"type": "integer", "maximum": 4}, 4, 3),
        ({"type": "number"}, 1.5, 2.5),
        ({"type": "boolean"}, False, True),
    ],
)
def test_other_types_move_away_from_the_current_value(schema, current, expected):
    change = pick({"f": schema}, {"f": current})
    assert change == Change(values={"f": expected})


@pytest.mark.parametrize("schema", [{**S, "enum": ["a", "b"]}, {"type": "integer"}, {"type": "boolean"}])
def test_without_a_current_value_an_equality_check_proves_nothing(schema):
    assert isinstance(pick({"f": schema}), NotRun)


def test_the_next_field_after_one_that_did_not_persist():
    assert list(pick({"a": S, "b": S}, skip={"a"}).values) == ["b"]
    assert isinstance(pick({"a": S}, skip={"a"}), NotRun)


def test_a_field_with_a_pattern_is_the_last_choice():
    assert list(pick({"a": {**S, "x-fkx-pattern": True}, "b": S}).values) == ["b"]


def test_marker_fits_the_minimum_length():
    assert len(pick({"a": {**S, "minLength": 30, "maxLength": 40}}).marker) == 30


@pytest.mark.parametrize("schema", [{"properties": {"a": S}}, {"items": S}])
def test_an_untyped_object_or_list_takes_no_marker(schema):
    assert isinstance(pick({"f": schema}), NotRun)
