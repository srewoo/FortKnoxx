"""An id is written to and deleted only when the stored record shows the scan made it."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from engines.api_testing.created import CreatedObjects
from engines.api_testing.identities import IdentitySession, identity_from_auth_config
from tests.api_testing.crud_app import BASE, COLLECTION, A, CrudApp, routes
from tests.api_testing.write_path_support import client_for, run_suite


class Seeded(CrudApp):
    """Thirty records from before the scan, ten to a listing page: ``real25`` is never on it."""

    def __init__(self) -> None:
        super().__init__()
        self.notes = {
            f"real{i}": {
                "id": f"real{i}",
                "ownerId": "u1",
                "entries": [],
                "createdAt": "2020-01-01T00:00:00Z",
            }
            for i in range(30)
        }
        self.deleted: list[str] = []

    def page(self) -> list[dict]:
        return list(self.notes.values())[:10]

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == COLLECTION and method == "GET":
            return httpx.Response(200, json=self.page())
        if path.startswith(COLLECTION + "/") and method == "DELETE":
            rid = path.rsplit("/", 1)[1]
            if rid in self.notes:
                self.deleted.append(rid)
        return super()._handle(request)


class NoItemGet(Seeded):
    """An upsert echoes an existing id, and the item route has no GET."""

    def _create(self, user: str, body: dict) -> httpx.Response:
        return httpx.Response(200, json={"id": "real25", **body})

    def _item(self, request: httpx.Request, user: str, rid: str) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(405)
        return super()._item(request, user, rid)


class CreatedWithoutEcho(Seeded):
    """201 with an existing id and nothing of what was sent."""

    def _create(self, user: str, body: dict) -> httpx.Response:
        return httpx.Response(201, json={"id": "real25"})


class OddEnvelope(Seeded):
    """An upsert echo, and an item view wrapped in a key nothing knows."""

    def _create(self, user: str, body: dict) -> httpx.Response:
        return httpx.Response(200, json={"id": "real25", **body})

    def _item(self, request: httpx.Request, user: str, rid: str) -> httpx.Response:
        if request.method == "GET" and rid in self.notes:
            return httpx.Response(200, json={"payload": self.notes[rid]})
        return super()._item(request, user, rid)


class Appends(Seeded):
    """The "child" is a value written into an existing record, which then sorts onto page 1."""

    def __init__(self, *, field: str = "entries", answer: str = "ok") -> None:
        super().__init__()
        self.field, self.reply, self.touched = field, answer, False

    def page(self) -> list[dict]:
        first = [self.notes["real25"]] if self.touched and "real25" in self.notes else []
        return [*first, *(n for i, n in self.notes.items() if i != "real25")][:5]

    def _create(self, user: str, body: dict) -> httpx.Response:
        self.touched = True
        parent = self.notes["real25"]
        if self.field == "entries":
            parent["entries"].append(body.get("text"))
        else:
            parent[self.field] = body.get("text")
        return httpx.Response(201, json=parent if self.reply == "parent" else {"message": "ok"})


class Merges(Seeded):
    """An upsert that writes the body into an existing record and answers it."""

    def _create(self, user: str, body: dict) -> httpx.Response:
        self.notes["real25"].update(body)
        return httpx.Response(200, json=self.notes["real25"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "app",
    [
        NoItemGet(),
        CreatedWithoutEcho(),
        OddEnvelope(),
        Appends(),
        Appends(answer="parent"),
        Appends(field="lastComment"),
        Merges(),
    ],
    ids=[
        "no-item-get",
        "201-no-echo",
        "odd-envelope",
        "string-child",
        "answers-parent",
        "latest-field",
        "merge",
    ],
)
async def test_should_never_delete_a_record_that_was_there_before_the_scan(app):
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert app.deleted == [] and "real25" in app.notes
    assert result["summary"]["test_data_left_at"]


@pytest.mark.asyncio
async def test_should_not_adopt_an_id_when_the_create_carried_nothing_to_recognise_it_by():
    app = CreatedWithoutEcho()
    async with client_for(app) as client:
        ledger = CreatedObjects()
        session = IdentitySession(identity_from_auth_config("primary", A), client)
        created = await ledger.create("setup", session, BASE + COLLECTION, {"quantity": 1})
        left = await ledger.sweep()
    assert created.made is None and app.deleted == []
    assert [e["object_id"] for e in left] == ["real25"]


class UpperCases(CrudApp):
    """Stores text upper-cased and answers a create with 200."""

    def _create(self, user: str, body: dict) -> httpx.Response:
        shouted: dict[str, Any] = {k: v.upper() if isinstance(v, str) else v for k, v in body.items()}
        made = super()._create(user, shouted)
        return httpx.Response(200, content=made.content, headers={"content-type": "application/json"})


@pytest.mark.asyncio
async def test_should_still_use_and_delete_an_object_whose_text_the_application_upper_cased():
    app = UpperCases()
    result = await run_suite(app, routes("PUT"), seed_canaries=False)
    assert app.made and app.notes == {}
    assert not result["summary"]["test_data_left_at"], json.dumps(result["summary"]["test_data_left_at"])
