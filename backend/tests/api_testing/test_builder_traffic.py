"""Shapes learned from imported traffic: names and types, never values."""

from __future__ import annotations

import json

import pytest

from engines.api_testing.builder.model import Source
from engines.api_testing.builder.traffic import merge_shape, traffic_shapes
from engines.api_testing.ingest import parse_har, parse_postman
from engines.api_testing.ingest.model import build_exchange

HOST = "shop.example.com"
HOSTS = {HOST}
JSON_HEADERS = [("Content-Type", "application/json; charset=utf-8")]


def ex(method, path, body=None, status=201, headers=JSON_HEADERS):
    text = json.dumps(body) if isinstance(body, dict | list) else body
    return build_exchange(method, f"https://{HOST}{path}", headers, text, status, None)


def only(exchanges):
    (shape,) = traffic_shapes(exchanges)
    return shape


def test_should_keep_names_and_types_but_no_values():
    body = {"title": "Quarterly-Plan-77", "seats": 4, "price": 2.5, "open": True,
            "settings": {"colour": "teal-secret"}, "tags": ["private-tag"]}  # fmt: skip
    shape = only([ex("POST", "/api/projects", body)])
    schema = shape.body.schema_
    assert shape.source is Source.TRAFFIC and shape.body.content_type == "application/json"
    kinds = {name: sub["type"] for name, sub in schema["properties"].items()}
    assert kinds == {"title": "string", "seats": "integer", "price": "number", "open": "boolean",
                     "settings": "object", "tags": "array"}  # fmt: skip
    assert schema["properties"]["tags"]["items"] == {"type": "string"}
    stored = shape.model_dump_json()
    for value in ("Quarterly-Plan-77", "teal-secret", "private-tag"):
        assert value not in stored


def test_should_require_what_every_sample_had_when_there_are_two():
    shape = only([ex("POST", "/api/a", {"name": "x", "note": "y"}), ex("POST", "/api/a", {"name": "z"})])
    assert shape.body.schema_["required"] == ["name"]
    assert set(shape.body.schema_["properties"]) == {"name", "note"}


def test_should_require_everything_from_a_single_sample():
    shape = only([ex("POST", "/api/a", {"name": "x", "note": "y"})])
    assert shape.body.schema_["required"] == ["name", "note"]


@pytest.mark.parametrize("status", [None, 301, 400, 422, 500])
def test_should_learn_nothing_from_requests_that_were_not_accepted(status):
    assert traffic_shapes([ex("POST", "/api/a", {"name": "x"}, status=status)]) == []


def test_should_ignore_reads():
    assert traffic_shapes([ex("GET", "/api/a?q=1", status=200)]) == []


def test_should_type_form_strings_only_when_literal():
    headers = [("Content-Type", "application/x-www-form-urlencoded")]
    exchange = ex("POST", "/api/a", "count=3&live=true&code=007&name=bob&password=hunter2", headers=headers)
    assert exchange.request_body["password"] == "<masked>"
    shape = only([exchange])
    kinds = {name: sub["type"] for name, sub in shape.body.schema_["properties"].items()}
    assert shape.body.content_type == "application/x-www-form-urlencoded"
    assert kinds == {"count": "integer", "live": "boolean", "code": "string", "name": "string",
                     "password": "string"}  # fmt: skip
    assert "hunter2" not in shape.model_dump_json()


def test_should_not_take_a_type_from_a_masked_value():
    shape = only([ex("POST", "/api/a", {"token": 12, "session": {"id": "s"}})])
    assert shape.body.schema_["properties"] == {"token": {"type": "string"}, "session": {"type": "string"}}


def test_should_drop_keys_that_are_data_rather_than_field_names():
    body = {"bob@example.org": 1, "3f2b8a9e-1c4d-4e5f-9a6b-7c8d9e0f1a2b": 2, "deadbeefdeadbeefdeadbeef": 3,
            "x" * 80: 4, "name": "n"}  # fmt: skip
    assert list(only([ex("POST", "/api/a", body)]).body.schema_["properties"]) == ["name"]


def test_should_bound_depth():
    body: dict = {"leaf": 1}
    for _ in range(30):
        body = {"n": body}
    assert len(only([ex("POST", "/api/a", body)]).model_dump_json()) < 2000


@pytest.mark.parametrize("body", ['{"a":', "x" * 40_000, "--b\r\nraw multipart"])
def test_should_skip_a_sample_whose_body_cannot_be_read(body):
    assert traffic_shapes([ex("POST", "/api/a", body)]) == []


def test_should_keep_a_write_without_a_body():
    assert only([ex("DELETE", "/api/a/7", status=204, headers=[])]).body is None


def test_should_name_query_parameters_without_their_values():
    shape = only([ex("DELETE", "/api/a/7?reason=because-secret&force=true", status=204, headers=[])])
    query = {p.name: (p.schema_["type"], p.required) for p in shape.params if p.location == "query"}
    assert query == {"reason": ("string", True), "force": ("boolean", True)}
    assert "because-secret" not in shape.model_dump_json()


def test_should_give_each_path_placeholder_its_own_name():
    shape = only([ex("PUT", "/api/users/12/orders/34", {"qty": 1}, status=200)])
    assert shape.template == "/api/users/{userId}/orders/{id}"
    assert [p.name for p in shape.params] == ["userId", "id"]


def test_should_merge_a_later_import_without_losing_the_earlier_one():
    old = only([ex("POST", "/api/a", {"name": "x", "count": 1})])
    new = only([ex("POST", "/api/a", {"name": "x", "count": 1.5, "extra": "e"})])
    merged = merge_shape(old, new)
    assert merged.body.schema_["required"] == ["name", "count"]
    assert merged.body.schema_["properties"]["count"] == {"type": "number"}
    assert set(merged.body.schema_["properties"]) == {"name", "count", "extra"}
    assert merge_shape(old, only([ex("POST", "/api/a", None, headers=[])])).body == old.body


def test_should_read_har_form_params_and_files():
    post = {"mimeType": "multipart/form-data; boundary=x", "params": [
        {"name": "caption", "value": "holiday-secret"}, {"name": "attachment", "fileName": "me.png"}]}  # fmt: skip
    har = {"log": {"entries": [{"request": {"method": "POST", "url": f"https://{HOST}/api/files",
                                            "headers": [], "postData": post},
                                "response": {"status": 201}}]}}  # fmt: skip
    (exchange,) = parse_har(har, HOSTS)
    shape = only([exchange])
    assert shape.body.content_type == "multipart/form-data"
    assert shape.body.schema_["properties"] == {
        "caption": {"type": "string"}, "attachment": {"type": "string", "format": "binary"}}  # fmt: skip
    assert "holiday-secret" not in shape.model_dump_json() and "me.png" not in shape.model_dump_json()


def _postman(body):
    request = {"method": "POST", "url": f"https://{HOST}/api/c", "body": body}
    return {"info": {"name": "c"}, "item": [{"request": request, "response": [{"code": 201}]}]}


@pytest.mark.parametrize(
    ("body", "content_type", "names"),
    [
        ({"mode": "formdata", "formdata": [
            {"key": "full_name", "value": "Ann", "type": "text"},
            {"key": "photo", "src": "/home/ann/me.png", "type": "file"},
            {"key": "old", "value": "1", "disabled": True}]}, "multipart/form-data", ["full_name", "photo"]),
        ({"mode": "urlencoded", "urlencoded": [
            {"key": "full_name", "value": "a&b=c"}, {"key": "off", "value": "1", "disabled": True}]},
         "application/x-www-form-urlencoded", ["full_name"]),
        ({"mode": "raw", "raw": '{"full_name": "Ann"}'}, "application/json", ["full_name"]),
    ],
)  # fmt: skip
def test_should_learn_each_postman_body_mode(body, content_type, names):
    exchanges, _ = parse_postman(_postman(body), HOSTS)
    shape = only(exchanges)
    assert shape.body.content_type == content_type
    assert list(shape.body.schema_["properties"]) == names
    assert "/home/ann" not in json.dumps([e.__dict__ for e in exchanges])
