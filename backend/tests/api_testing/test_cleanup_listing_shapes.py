"""What a listing answer can prove: only rows count, a money total is not a page, child ids are not ids."""

from __future__ import annotations

import httpx
import pytest

from tests.api_testing.crud_app import COLLECTION, CrudApp, routes
from tests.api_testing.test_cleanup_two_proofs import Seeded, Upsert
from tests.api_testing.write_path_support import run_suite


class WarmingUp(Upsert):
    """Answers 200 with no list until the first create, then lists everything."""

    def __init__(self, answer: dict) -> None:
        super().__init__()
        self.answer = answer

    def listing(self) -> list[dict]:
        return list(self.notes.values())

    def _handle(self, request: httpx.Request) -> httpx.Response:
        cold = self.notes["real25"]["text"] == "REAL"
        if request.url.path == COLLECTION and request.method == "GET" and cold:
            return httpx.Response(200, json=self.answer)
        return super()._handle(request)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [{"message": "warming up"}, {"message": "warming up", "errors": []}, {}],
    ids=["message", "empty-errors", "empty-object"],
)
async def test_should_delete_nothing_when_the_listing_before_the_create_held_no_list(answer):
    app = WarmingUp(answer)
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert app.deleted == [] and "real25" in app.notes
    assert any(e["url"].endswith("/real25") for e in result["summary"]["test_data_left_at"])


class Wrapped(CrudApp):
    """An honest application whose listing is ``wrap(rows)``."""

    def __init__(self, wrap) -> None:
        super().__init__()
        self.wrap = wrap

    def _handle(self, request: httpx.Request) -> httpx.Response:
        response = super()._handle(request)
        if request.url.path == COLLECTION and request.method == "GET" and response.status_code == 200:
            return httpx.Response(200, json=self.wrap(response.json()))
        return response

    def _create(self, user: str, body: dict) -> httpx.Response:
        self.count += 1
        rid = str(self.count)  # small integers, as the child ids are
        self.notes[rid] = {"id": rid, "ownerId": user, "text": body.get("text") or body.get("name")}
        self.made.append(rid)
        return httpx.Response(201, json=self.notes[rid])


def comments(rows):
    return [{**row, "comments": [{"id": str(i), "by": "x"} for i in range(1, 50)]} for row in rows]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "wrap",
    [
        lambda rows: {"items": rows, "total": 4999},
        lambda rows: {"items": rows, "count": 4999},
        lambda rows: {"id": "7", "currency": "EUR", "items": [{"id": "line"}, *rows], "total": 4999},
        lambda rows: {"data": {"items": rows}},
        lambda rows: {"notes": rows},
        comments,
        lambda rows: {"items": comments(rows), "meta": {"tags": ["a"]}},
    ],
    ids=["money-total", "money-count", "order", "nested-envelope", "named-key", "child-ids", "wrapped-child-ids"],
)  # fmt: skip
async def test_should_clean_up_fully_behind_an_honest_listing(wrap):
    app = Wrapped(wrap)
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert len(app.made) > 1 and app.notes == {}
    assert result["summary"]["test_data_left_at"] == []


class Grouped(Upsert):
    """Old notes are grouped in folders, under the collection's name; the upsert writes into one."""

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == COLLECTION and request.method == "GET":
            return httpx.Response(200, json=[{"id": "f1", "notes": list(self.notes.values())}])
        return Seeded._handle(self, request)


@pytest.mark.asyncio
async def test_should_count_a_grouped_object_as_one_that_was_already_there():
    app = Grouped()
    await run_suite(app, routes("PUT"), seed_canaries=False)
    assert app.deleted == [] and "real25" in app.notes


class PagedBody(Upsert):
    """One page of thirty, said in the body; the upserted record is added to it."""

    def __init__(self, envelope, size: int) -> None:
        super().__init__()
        self.envelope, self.size = envelope, size

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == COLLECTION and request.method == "GET":
            rows = list(self.notes.values())[: self.size]
            if self.notes["real25"]["text"] != "REAL":
                rows = [self.notes["real25"], *rows]
            return httpx.Response(200, json=self.envelope(rows))
        return Seeded._handle(self, request)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("envelope", "size"),
    [
        (lambda rows: {"items": rows, "total": 30}, 10),
        (lambda rows: {"items": rows, "total": 30, "page": 1}, 3),
        (lambda rows: {"data": rows, "meta": {"total": 30}}, 10),
        (lambda rows: {"results": rows, "count": 30, "next": "?page=2"}, 3),
        (lambda rows: {"data": rows, "totalCount": 30}, 3),
    ],
    ids=["full-page-total", "total-and-page", "meta-total", "count-and-next", "total-count"],
)
async def test_should_still_treat_a_paginated_listing_as_a_part(envelope, size):
    app = PagedBody(envelope, size)
    await run_suite(app, routes("PUT"), seed_canaries=False)
    assert app.deleted == [] and "real25" in app.notes
