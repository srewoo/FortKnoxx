"""A description is untrusted input: schemas are expanded locally, bounded, and never executed."""

from __future__ import annotations

import datetime
import json
import socket

import pytest

from engines.api_testing.builder.normalise import Expander, TooLarge, too_big


def expand(node, doc=None, nodes=20_000):
    expander = Expander(doc or {}, nodes)
    return expander.schema(node), expander.notes


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a description made the builder open a connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def test_local_references_are_expanded_including_escaped_names():
    doc = {"components": {"schemas": {"a/b~c": {"type": "string", "minLength": 2}}}}
    node = {"type": "object", "properties": {"x": {"$ref": "#/components/schemas/a~1b~0c"}}}
    assert expand(node, doc)[0]["properties"]["x"] == {"type": "string", "minLength": 2}


@pytest.mark.parametrize(
    "ref", ["http://169.254.169.254/latest", "other.yaml#/A", "file:///etc/passwd", "#/nowhere"]
)
def test_other_references_are_noted_and_never_fetched(no_network, ref):
    schema, notes = expand({"$ref": ref})
    assert schema == {"x-fkx-cut": True} and any("reference" in n for n in notes)


def test_a_cycle_is_cut():
    doc = {"d": {"N": {"type": "object", "properties": {"next": {"$ref": "#/d/N"}}}}}
    schema, _ = expand({"$ref": "#/d/N"}, doc)
    assert schema["properties"]["next"] == {"x-fkx-cut": True}


def test_depth_stops_at_six_levels():
    node: dict = {"type": "string"}
    for _ in range(12):
        node = {"type": "object", "properties": {"a": node}}
    text = json.dumps(expand(node)[0])
    assert "x-fkx-cut" in text and text.count('"properties"') == 6


def test_wide_expansion_runs_out_of_budget():
    doc = {"d": {f"L{i}": {"allOf": [{"$ref": f"#/d/L{i + 1}"}] * 10} for i in range(12)}}
    doc["d"]["L12"] = {"type": "string"}
    with pytest.raises(TooLarge):
        expand({"$ref": "#/d/L0"}, doc)


def test_a_long_chain_of_references_does_not_overflow_the_stack():
    doc = {"d": {f"R{i}": {"$ref": f"#/d/R{i + 1}"} for i in range(5000)}}
    assert expand({"$ref": "#/d/R0"}, doc)[0] == {"x-fkx-cut": True}


def test_patterns_are_removed_and_only_remembered():
    node = {"type": "string", "pattern": "^(a+)+$", "patternProperties": {"(a+)+$": {}}}
    schema, _ = expand(node)
    assert schema == {"type": "string", "x-fkx-pattern": True}


@pytest.mark.parametrize(
    ("node", "expected"),
    [
        ({"type": "string", "nullable": True}, {"type": ["string", "null"]}),
        ({"minimum": 1, "exclusiveMinimum": True}, {"exclusiveMinimum": 1}),
        ({"maximum": 9, "exclusiveMaximum": False}, {"maximum": 9}),
    ],
)
def test_openapi_3_0_forms_become_json_schema(node, expected):
    assert expand(node)[0] == expected


def test_read_only_leaves_the_request_and_write_only_stays():
    node = {
        "type": "object",
        "required": ["id", "password"],
        "properties": {"id": {"readOnly": True}, "password": {"type": "string", "writeOnly": True}},
    }
    schema, _ = expand(node)
    assert list(schema["properties"]) == ["password"] and schema["required"] == ["password"]


def test_all_of_is_one_object():
    doc = {"d": {"Base": {"type": "object", "required": ["a"], "properties": {"a": {"type": "string"}}}}}
    node = {"allOf": [{"$ref": "#/d/Base"}, {"required": ["b"], "properties": {"b": {"type": "integer"}}}]}
    schema, _ = expand(node, doc)
    assert schema["type"] == "object" and schema["required"] == ["a", "b"]
    assert set(schema["properties"]) == {"a", "b"}


def test_junk_keywords_are_dropped_and_unsupported_ones_noted():
    node = {
        "$id": "http://evil.test/s",
        "$dynamicRef": "#x",
        "not": {},
        "minLength": "ten",
        "maxLength": True,
        "multipleOf": 0,
        "minimum": float("nan"),
        "required": "name",
        "properties": ["a"],
        "type": "strin",
        "enum": [],
        "default": datetime.date(2026, 1, 2),
    }
    schema, notes = expand(node)
    assert schema == {"default": "2026-01-02"}
    assert any("not" in n for n in notes) and any("$dynamicRef" in n for n in notes)
    json.dumps(schema, allow_nan=False)


def test_a_yaml_alias_bomb_is_too_big():
    bomb: list = ["x"]
    for _ in range(30):
        bomb = [bomb, bomb]
    loop: list = []
    loop.append(loop)
    assert too_big(bomb) and too_big(loop) and not too_big({"paths": {}})


@pytest.mark.parametrize("key", ["minimum", "multipleOf", "minLength", "maxItems"])
def test_a_number_too_large_to_be_one_is_dropped(key):
    assert expand({key: 10**400})[0] == {}
