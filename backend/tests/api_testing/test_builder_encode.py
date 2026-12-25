"""From an instance to bytes: nothing in it may move the request somewhere else."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing.builder import NotRun, NotRunReason, OperationShape, Source
from engines.api_testing.builder.encode import prepare
from engines.api_testing.builder.generate import Instance
from engines.api_testing.builder.values import FileValue

BASE = "http://t.test/app"
FORM, MULTI = "application/x-www-form-urlencoded", "multipart/form-data"


def op(template="/a", content_type=None, params=(), encoding=None):
    body = {"content_type": content_type, "encoding": encoding or {}} if content_type else None
    return OperationShape(
        method="POST", template=template, source=Source.SPEC, body=body, params=list(params)
    )


def made(body=None, path=None, query=None):
    return Instance(
        path=path or {}, query=query or {}, body=body, has_body=body is not None, value_sources={}
    )


def test_path_values_stay_one_segment():
    request = prepare(op("/o/{oid}/x"), BASE, made(path={"oid": "a/b?c#d %2e"}))
    assert request.url == "http://t.test/app/o/a%2Fb%3Fc%23d%20%252e/x"
    assert httpx.URL(request.url).raw_path == b"/app/o/a%2Fb%3Fc%23d%20%252e/x"


@pytest.mark.parametrize("value", [".", "..", "", None])
def test_dot_and_empty_path_values_are_refused(value):
    result = prepare(op("/o/{oid}"), BASE, made(path={"oid": value}))
    assert isinstance(result, NotRun) and result.fields == ["oid"]


@pytest.mark.parametrize("template", ["o", "/a/../b", "/a/%2E%2e", "/a?x=1", "/a#b", "/o/{missing}"])
def test_templates_that_are_not_a_plain_path_are_refused(template):
    assert isinstance(prepare(op(template), BASE, made()), NotRun)


@pytest.mark.parametrize(
    ("style", "explode", "value", "expected"),
    [
        ("form", True, ["a", "b"], "q=a&q=b"),
        ("form", False, ["a", "b"], "q=a%2Cb"),
        ("pipeDelimited", False, ["a", "b"], "q=a%7Cb"),
        ("spaceDelimited", False, ["a", "b"], "q=a+b"),
        ("deepObject", True, {"k": 1}, "q%5Bk%5D=1"),
        ("form", True, True, "q=true"),
        ("form", True, "x&y=z", "q=x%26y%3Dz"),
    ],
)
def test_query_styles(style, explode, value, expected):
    params = [{"name": "q", "location": "query", "style": style, "explode": explode}]
    assert prepare(op(params=params), BASE, made(query={"q": value})).url == f"{BASE}/a?{expected}"


def test_method_override_never_leaves():
    body = {"_method": "DELETE", "a": {"_method": "PUT", "b": 1}}
    request = prepare(op(content_type="application/json"), BASE, made(body, query={"_method": "DELETE"}))
    assert request.json_body == {"a": {"b": 1}} and request.url == f"{BASE}/a"


def test_json_keeps_its_declared_type_and_carries_files_as_base64():
    file = FileValue("a.txt", "text/plain", b"hi")
    request = prepare(op(content_type="application/merge-patch+json"), BASE, made({"f": file}))
    assert request.content_type == "application/merge-patch+json"
    assert request.json_body == {"f": "aGk="} and request.content is None


def test_form():
    body = {"a": "x y", "b": [1, 2], "c": {"d": True}, "n": None}
    request = prepare(op(content_type=FORM), BASE, made(body))
    assert request.content == b"a=x+y&b=1&b=2&c=%7B%22d%22%3A+true%7D"
    assert request.content_type == FORM and request.json_body is None


def test_multipart():
    body = {"f": FileValue("a.txt", "text/plain", b"hi"), "caption": "c", "meta": {"k": 1}}
    request = prepare(op(content_type=MULTI, encoding={"meta": "application/json"}), BASE, made(body))
    boundary = request.content_type.split("boundary=")[1].encode()
    parts = request.content.split(b"--" + boundary)[1:-1]
    assert b'name="f"; filename="a.txt"' in parts[0] and b"\r\n\r\nhi" in parts[0]
    assert b'name="caption"\r\n\r\nc' in parts[1] and b"filename" not in parts[1]
    assert b"Content-Type: application/json" in parts[2] and json.dumps({"k": 1}).encode() in parts[2]


def test_a_hostile_part_name_cannot_add_headers():
    body = {'a"\r\nX-Evil: 1': "v"}
    request = prepare(op(content_type=MULTI), BASE, made(body))
    assert b"\r\nX-Evil" not in request.content


@pytest.mark.parametrize(
    ("content_type", "body", "reason"),
    [
        ("application/json", {"a": "x" * 70_000}, NotRunReason.UNSATISFIABLE_CONSTRAINT),
        (FORM, {"a": "x" * 70_000}, NotRunReason.UNSATISFIABLE_CONSTRAINT),
        (FORM, ["a"], NotRunReason.UNSATISFIABLE_CONSTRAINT),
        ("text/xml", {"a": 1}, NotRunReason.UNSUPPORTED_CONTENT_TYPE),
    ],
)
def test_what_cannot_be_written_is_said(content_type, body, reason):
    result = prepare(op(content_type=content_type), BASE, made(body))
    assert result.reason is reason and result.source is Source.SPEC


def test_a_declared_text_part_is_not_quoted_and_a_bad_type_is_ignored():
    encoding = {"note": "text/plain", "other": "a/b\r\nX-Evil: 1"}
    request = prepare(op(content_type=MULTI, encoding=encoding), BASE, made({"note": "hi", "other": "x"}))
    assert b"Content-Type: text/plain\r\n\r\nhi\r\n" in request.content
    assert b"X-Evil" not in request.content
