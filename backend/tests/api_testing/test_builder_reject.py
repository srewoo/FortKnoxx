"""Reading why a request was refused, without keeping what was sent.

The FastAPI, marshmallow and jsonschema fixtures were captured from the installed
libraries (FastAPI with pydantic 2.12, marshmallow 4.3). The ``errors[]`` and
"is required" layouts are written from memory of express-validator and common APIs.
"""

from __future__ import annotations

import json
import time

import pytest

from engines.api_testing.builder.reject import named_fields, scrub, summary

FASTAPI = json.dumps({"detail": [
    {"type": "string_too_short", "loc": ["body", "name"], "msg": "String should have at least 3 characters",
     "input": "ab"},
    {"type": "missing", "loc": ["body", "visibility"], "msg": "Field required", "input": {"name": "ab"}},
    {"type": "literal_error", "loc": ["body", "settings", "colour"], "msg": "Input should be 'red' or 'blue'"},
    {"type": "missing", "loc": ["body", "lines", 0, "qty"], "msg": "Field required"},
    {"type": "missing", "loc": ["query", "reason"], "msg": "Field required"},
]})  # fmt: skip


@pytest.mark.parametrize(
    ("text", "fields"),
    [
        (FASTAPI, ["name", "visibility", "settings.colour", "lines.qty"]),
        ('{"settings": {"colour": ["Missing data for required field."]}}', ["settings.colour"]),
        ('{"name": ["This field is required."], "status": "fail"}', ["name"]),
        ('{"errors": [{"field": "title", "message": "required"}, {"path": "qty", "msg": "bad"},'
         ' {"param": "note"}, {"path": "page", "location": "query"}]}', ["title", "qty", "note"]),
        ("'name' is a required property", ["name"]),
        ('{"error": "title is required"}', ["title"]),
        ('{"message": "\\"price\\" is required"}', ["price"]),
    ],
)  # fmt: skip
def test_should_name_the_fields_a_rejection_asks_for(text, fields):
    assert named_fields(text) == fields


@pytest.mark.parametrize("name", [
    "role", "isAdmin", "_method", "x-http-method-override", "settings.role", "ownerId", "userId",
    "../../etc", "http://evil.example/x", "a b", "x" * 80, "field", "__proto__",
])  # fmt: skip
def test_should_not_let_the_target_name_a_field_it_must_not(name):
    text = json.dumps({"detail": [{"loc": ["body", name], "msg": "Field required"}]})
    assert named_fields(text) == []


def test_should_read_only_the_start_of_a_message_and_cap_the_fields():
    many = json.dumps({"errors": [{"field": f"f{i}"} for i in range(200)]})
    assert len(named_fields(many[:100_000])) <= 20
    assert named_fields(" " * 5000 + "title is required") == []


@pytest.mark.parametrize("text", ["", "<html>oops</html>", "null", "[1,2]", '{"detail": 3}', "{" * 3000])
def test_should_name_nothing_in_a_message_it_does_not_understand(text):
    assert named_fields(text) == []


def test_should_remove_everything_that_was_sent_and_anything_that_looks_private():
    sent = [{"email": "zed@corp.example", "pin": 4821, "nested": {"note": "Zebra Holdings"}, "ok": True}]
    text = (
        "Zebra Holdings with pin 4821 and zed@corp.example clashes with other.person@else.example, "
        "session 9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f00 line one\nline two"
    )
    out = scrub(text, sent)
    for secret in ("Zebra Holdings", "4821", "zed@corp", "other.person", "9f8a7b6c5d4e", "\n"):
        assert secret not in out
    assert "clashes with" in out and len(scrub("y " * 400, [])) <= 300


def test_should_not_shred_words_to_remove_a_short_value():
    assert scrub("at least 10 characters, got a", ["a", 1]) == "at least 10 characters, got ***"


def test_should_summarise_the_messages_without_the_echoed_input():
    echoed = json.dumps({"detail": [{"loc": ["body", "name"], "msg": "too short", "input": "Secret Name"}],
                         "record": {"owner": "someone else"}})  # fmt: skip
    out = summary(echoed, [])
    assert out == "name: too short"
    assert summary('{"error": "title taken"}', []) == "title taken"
    assert summary('{"records": [{"card": "4111"}]}', []) == ""


def test_should_scrub_a_hostile_message_quickly():
    started = time.perf_counter()
    scrub("a" * 2000 + "@" + "b" * 2000, [])
    assert time.perf_counter() - started < 0.05
