"""OpenAPI 3 and Swagger 2 documents become one operation shape per method and path."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

from engines.api_testing.builder import NotRunReason, Source
from engines.api_testing.builder.openapi import load_spec, parse_spec, repository_shapes, shapes_from_text
from tests.api_testing.fake_strict_app import StrictApp

JSON = "application/json"
BACKEND = Path(__file__).resolve().parents[2]


def by_op(doc):
    return {(s.method, s.template): s for s in parse_spec(doc)}


def doc3(paths, **extra):
    return {"openapi": "3.0.3", "paths": paths, **extra}


def post(content, **extra):
    return doc3({"/a": {"post": {"requestBody": {"content": content}, **extra}}})


def test_fastapis_own_document():
    shapes = by_op(StrictApp().app.openapi())
    project = shapes[("POST", "/api/projects")]
    assert project.source is Source.SPEC and project.body.content_type == JSON
    assert project.body.schema_["properties"]["settings"]["properties"]["colour"]["enum"] == ["red", "blue"]
    assert project.body.schema_["additionalProperties"] is False and project.blocker is None
    delete = shapes[("DELETE", "/api/projects/{project_id}")]
    assert {(p.name, p.location, p.required) for p in delete.params} == {
        ("project_id", "path", True),
        ("reason", "query", True),
    }
    assert delete.body is None
    assert shapes[("POST", "/api/contacts")].body.content_type == "application/x-www-form-urlencoded"
    upload = shapes[("POST", "/api/files")].body
    assert upload.content_type == "multipart/form-data"
    assert upload.schema_["properties"]["attachment"]["format"] == "binary"


def test_path_level_parameters_merge_with_the_operations_own():
    doc = doc3(
        {
            "/a/{id}": {
                "parameters": [
                    {"name": "id", "in": "path", "schema": {"type": "string"}},
                    {"$ref": "#/components/parameters/Q"},
                ],
                "get": {
                    "parameters": [{"name": "q", "in": "query", "required": True, "example": "x"}],
                },
            }
        },
        components={"parameters": {"Q": {"name": "q", "in": "query", "schema": {"type": "string"}}}},
    )
    params = {p.name: p for p in by_op(doc)[("GET", "/a/{id}")].params}
    assert (params["id"].required, params["id"].style, params["id"].explode) == (True, "simple", False)
    assert (params["q"].required, params["q"].example, params["q"].style) == (True, "x", "form")


@pytest.mark.parametrize(
    ("param", "blocked"),
    [
        ({"name": "X-Tenant", "in": "header", "required": True}, True),
        ({"name": "session", "in": "cookie", "required": True}, True),
        ({"name": "X-Trace", "in": "header"}, False),
        ({"name": "Authorization", "in": "header", "required": True}, False),
        ({"name": "Content-Type", "in": "header", "required": True}, False),
    ],
)
def test_required_header_and_cookie_parameters_block(param, blocked):
    shape = by_op(doc3({"/a": {"post": {"parameters": [param]}}}))[("POST", "/a")]
    assert shape.params == []
    assert shape.blocker == (NotRunReason.UNSUPPORTED_PARAMETER if blocked else None)
    assert shape.blocker_fields == ([param["name"]] if blocked else [])


@pytest.mark.parametrize("kind", ["application/xml", "application/json-patch+json", "application/x-protobuf"])
def test_content_types_the_builder_cannot_write(kind):
    shape = by_op(post({kind: {"schema": {}}}))[("POST", "/a")]
    assert shape.body is None and shape.blocker is NotRunReason.UNSUPPORTED_CONTENT_TYPE
    assert shape.blocker_fields == [kind]


def test_json_is_preferred_and_the_rest_kept_for_later():
    content = {
        "multipart/form-data": {"schema": {}, "encoding": {"meta": {"contentType": JSON}}},
        "application/merge-patch+json": {"schema": {}, "examples": {"one": {"value": {"a": 1}}}},
        "text/xml": {},
    }
    shape = by_op(post(content))[("POST", "/a")]
    assert shape.body.content_type == "application/merge-patch+json"
    assert shape.body.examples == [{"a": 1}]
    assert [b.content_type for b in shape.other_bodies] == ["multipart/form-data"]
    assert shape.other_bodies[0].encoding == {"meta": JSON}


def test_a_body_on_delete_is_ignored():
    doc = doc3({"/a": {"delete": {"requestBody": {"content": {JSON: {"schema": {}}}}}}})
    shape = by_op(doc)[("DELETE", "/a")]
    assert shape.body is None and shape.blocker is None and shape.notes


def test_swagger_2_body_form_and_base_path():
    doc = {
        "swagger": "2.0",
        "basePath": "/v2/",
        "host": "evil.test",
        "definitions": {"Pet": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}},
        "paths": {
            "/pets": {
                "post": {"parameters": [{"name": "body", "in": "body", "schema": {"$ref": "#/definitions/Pet"}}]},
                "get": {
                    "parameters": [
                        {"name": "tag", "in": "query", "type": "array", "items": {"type": "string"},
                         "collectionFormat": "multi"},
                        {"name": "ids", "in": "query", "type": "array", "collectionFormat": "pipes"},
                    ]
                },
            },
            "/pets/{petId}/photo": {
                "post": {
                    "parameters": [
                        {"name": "petId", "in": "path", "required": True, "type": "integer"},
                        {"name": "photo", "in": "formData", "type": "file", "required": True},
                        {"name": "note", "in": "formData", "type": "string", "maxLength": 9},
                    ]
                }
            },
        },
    }  # fmt: skip
    shapes = by_op(doc)
    pet = shapes[("POST", "/v2/pets")].body
    assert (pet.content_type, pet.schema_["required"]) == (JSON, ["name"])
    tag, ids = shapes[("GET", "/v2/pets")].params
    assert (tag.style, tag.explode, tag.schema_["type"]) == ("form", True, "array")
    assert (ids.style, ids.explode) == ("pipeDelimited", False)
    photo = shapes[("POST", "/v2/pets/{petId}/photo")]
    assert photo.body.content_type == "multipart/form-data"
    assert photo.body.schema_["required"] == ["photo"]
    assert photo.body.schema_["properties"]["photo"] == {"type": "string", "format": "binary"}
    assert photo.body.schema_["properties"]["note"] == {"type": "string", "maxLength": 9}
    assert photo.params[0].schema_ == {"type": "integer"}


@pytest.mark.parametrize(
    "path",
    ["a", "//evil.test/x", "/a/../admin", "/a/%2e%2e/b", "/a?x=1", "/a#f", "/a b", "/a\\b", "/a\r\nHost: x"],
)
def test_paths_that_could_leave_the_target_are_skipped(path):
    assert parse_spec(doc3({path: {"post": {}}})) == []


def test_server_hosts_are_ignored_and_only_the_prefix_is_kept():
    doc = doc3({"/a": {"post": {}}}, servers=[{"url": "https://evil.test/api/v1/"}])
    assert [s.template for s in parse_spec(doc)] == ["/api/v1/a"]
    assert parse_spec(doc3({"/a": {"post": {}}}, servers=[{"url": "http://["}]))[0].template == "/a"


@pytest.mark.parametrize(
    "operation",
    [None, "x", {"parameters": "no"}, {"parameters": [1, {"in": "query"}]}, {"requestBody": []},
     {"requestBody": {"content": {JSON: {"schema": "nonsense", "examples": [1], "encoding": 3}}}}],
)  # fmt: skip
def test_malformed_operations_do_not_stop_the_others(operation):
    shapes = parse_spec(doc3({"/bad": {"post": operation}, "/good": {"post": {}}}))
    assert "/good" in [s.template for s in shapes]


def test_one_operation_too_large_is_blocked_not_the_whole_document():
    wide = {"type": "object", "properties": {f"p{i}": {"type": "string"} for i in range(30_000)}}
    doc = post({JSON: {"schema": wide}})
    doc["paths"]["/b"] = {"post": {}}
    shapes = by_op(doc)
    assert shapes[("POST", "/a")].blocker is NotRunReason.UNSATISFIABLE_CONSTRAINT
    assert shapes[("POST", "/b")].blocker is None


ALIAS_BOMB = "openapi: 3.0.0\nx-a: &a [x,x,x,x,x,x,x,x,x]\n" + "".join(
    f"x-{n}: &{n} [{','.join(['*' + p] * 9)}]\n" for p, n in zip("abcdefg", "bcdefgh", strict=True)
) + "paths:\n  /a:\n    post: {}\n"  # fmt: skip


@pytest.mark.parametrize("text", [ALIAS_BOMB, "openapi: 3.0.0\npaths: &p\n  /a: *p\n"])
def test_alias_bombs_and_self_references_give_nothing(text):
    started = time.monotonic()
    doc = load_spec(text)
    assert doc is None or parse_spec(doc) == [] or len(parse_spec(doc)) <= 1
    assert time.monotonic() - started < 20


@pytest.mark.parametrize("text", ["", "services: {}", "openapi: 3.0.0\npaths: [", "openapi: 3.0.0\npaths: 3"])
def test_what_is_not_a_description_is_not_one(text):
    assert load_spec(text) is None


def test_a_live_description_over_the_size_cap_is_refused():
    assert load_spec("openapi: 3.0.0\npaths: {}\n#" + "x" * 5_000_001) is None


@pytest.mark.asyncio
async def test_parsing_a_fetched_document():
    shapes = await shapes_from_text('{"openapi": "3.1.0", "paths": {"/a": {"post": {}}}}')
    assert [(s.method, s.template) for s in shapes] == [("POST", "/a")]


def test_repository_descriptions(tmp_path):
    (tmp_path / "openapi.yml").write_text("openapi: 3.0.1\npaths:\n  /a:\n    post: {}\n")
    (tmp_path / "other.yml").write_text("openapi: 3.0.1\npaths:\n  /a:\n    post: {}\n  /b:\n    put: {}\n")
    assert [(s.method, s.template) for s in repository_shapes(str(tmp_path))] == [
        ("POST", "/a"),
        ("PUT", "/b"),
    ]


@pytest.mark.parametrize("head", ["openapi: 3.0.0\npaths: ", '{"openapi": "3.0.0", "paths": '])
def test_deep_nesting_from_the_target_does_not_crash_the_process(head):
    # In a child process: libyaml's loader overflows the C stack on this and takes the interpreter with it.
    script = (
        "from engines.api_testing.builder.openapi import load_spec;"
        f"print(load_spec({head!r} + '[' * 2_000_000))"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], cwd=BACKEND, capture_output=True, text=True, timeout=60
    )
    assert (done.returncode, done.stdout.strip()) == (0, "None")
