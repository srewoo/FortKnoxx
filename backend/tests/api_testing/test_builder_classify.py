"""What a response means for the request that drew it, and the id of what it created."""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing.builder.classify import Outcome, classify, created_id

ITEM, COLLECTION = "/api/a/{id}", "/api/a"
URL = "http://app.test/api/a"


def response(status, json=None, headers=None, text=None):
    if text is not None:
        return httpx.Response(status, text=text, headers=headers)
    return httpx.Response(status, json=json, headers=headers)


@pytest.mark.parametrize(
    ("resp", "template", "outcome"),
    [
        (response(201, {"id": 1}), COLLECTION, Outcome.ACCEPTED),
        (response(204), ITEM, Outcome.ACCEPTED),
        (response(200, {"error": "bad title"}), COLLECTION, Outcome.REJECTED),
        (response(400), COLLECTION, Outcome.REJECTED),
        (response(422), COLLECTION, Outcome.REJECTED),
        (response(415), COLLECTION, Outcome.UNSUPPORTED_TYPE),
        (response(401), COLLECTION, Outcome.NOT_AUTHORISED),
        (response(403), ITEM, Outcome.NOT_AUTHORISED),
        (response(404), ITEM, Outcome.DEPENDENCY),
        (response(404), COLLECTION, Outcome.REFUSED),
        (response(302), COLLECTION, Outcome.REDIRECTED),
        (response(409), COLLECTION, Outcome.CONFLICT),
        (response(429), COLLECTION, Outcome.BUDGET),
        (response(503), COLLECTION, Outcome.SERVER_ERROR),
        (None, COLLECTION, Outcome.NO_RESPONSE),
    ],
)  # fmt: skip
def test_should_classify_each_answer(resp, template, outcome):
    assert classify(resp, template) is outcome


@pytest.mark.parametrize(
    ("resp", "found"),
    [
        (response(201, {"id": 7}), "7"),
        (response(201, {"_id": "abc"}), "abc"),
        (response(201, {"data": {"uuid": "u-1"}}), "u-1"),
        (response(201, {"a": {"id": 3}}), "3"),
        (response(201, {"book_title": "Dune II"}), "Dune II"),
        (response(201, headers={"Location": "/api/a/55"}, text=""), "55"),
        (response(201, headers={"Location": "http://app.test/api/a/56/"}, text=""), "56"),
        (response(201, {"message": "ok"}), None),
        (response(201, {"id": True}), None),
    ],
)
def test_should_find_the_id_of_what_was_created(resp, found):
    assert created_id(resp, URL, ("book_title",)) == found


@pytest.mark.parametrize(
    "rid", ["../users/1", "1?all=true", "1#x", "..", "%2e%2e", "a\\b", "a\nb", "x" * 300]
)
def test_should_refuse_an_id_that_would_address_something_else(rid):
    # Cleanup deletes ``collection/id``: a hostile id must not choose what gets deleted.
    assert created_id(response(201, {"id": rid}), URL) is None


@pytest.mark.parametrize("location", [
    "http://evil.example/api/a/1", "/api/users/1", "/api/a/1/2", "//evil.example/api/a/1", "/api/a",
])  # fmt: skip
def test_should_ignore_a_location_outside_the_collection(location):
    assert created_id(response(201, headers={"Location": location}, text=""), URL) is None
