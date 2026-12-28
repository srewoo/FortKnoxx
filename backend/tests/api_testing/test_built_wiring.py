"""The checks send built requests only when a scan carries a factory; without one nothing changes."""

from __future__ import annotations

import json

import httpx
import pytest

from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.model import Override
from engines.api_testing.builder.schema_factory import SchemaFactory
from engines.api_testing.builder.send import Sender
from engines.api_testing.created import created_by
from engines.api_testing.proof import run_proof
from engines.api_testing.proofs_write import cross_user_update_proof
from engines.specialized.write_access_probe import _BENIGN
from tests.api_testing.builder_kit import BASE, client, session, shape

NOTES = f"{BASE}/api/notes"
_FIELDS = {
    "subject": {"type": "string", "maxLength": 60},
    "level": {"type": "string", "enum": ["low", "high"]},
}
SHAPES = [
    shape("POST", "/api/notes", _FIELDS, ["subject", "level"]),
    shape("PUT", "/api/notes/{id}", _FIELDS, ["subject", "level"]),
    shape("PATCH", "/api/notes/{id}", _FIELDS),
]
ROUTES = [("GET", "/api/notes"), ("GET", "/api/notes/{id}"), ("DELETE", "/api/notes/{id}")]


class StrictNotes:
    """Refuses any field it does not know and any note without ``subject`` and ``level``."""

    def __init__(self, *, owner_only: bool = True) -> None:
        self.rows: dict[str, dict] = {}
        self.sent: list[tuple[str, str, dict]] = []
        self.owner_only = owner_only

    def __call__(self, request: httpx.Request) -> httpx.Response:
        who = request.headers.get("authorization", "")
        body = json.loads(request.content or b"{}")
        rid = request.url.path.removeprefix("/api/notes").strip("/")
        self.sent.append((request.method, request.url.path, body))
        if request.method == "GET" and not rid:
            return httpx.Response(200, json=[r for r in self.rows.values() if r["owner"] == who])
        if request.method == "POST":
            if set(body) - set(_FIELDS) or set(_FIELDS) - set(body) or body["level"] not in ("low", "high"):
                return httpx.Response(422, json={"detail": "invalid"})
            row = {**body, "id": str(len(self.rows) + 1), "owner": who}
            self.rows[row["id"]] = row
            return httpx.Response(201, json=row)
        row = self.rows.get(rid)
        if row is None:
            return httpx.Response(404)
        if row["owner"] != who and (self.owner_only or request.method == "DELETE"):
            return httpx.Response(403)
        if request.method == "GET":
            return httpx.Response(200, json=row)
        if request.method == "DELETE":
            del self.rows[rid]
            return httpx.Response(204)
        if set(body) - set(_FIELDS) or (request.method == "PUT" and set(_FIELDS) - set(body)):
            return httpx.Response(422, json={"detail": "invalid"})
        row.update(body)
        return httpx.Response(200, json=row)


def with_factory(http: httpx.AsyncClient, shapes=SHAPES, overrides=None) -> SchemaFactory:
    catalog = Catalog(BASE, shapes, routes=[(s.method, s.template) for s in shapes] + ROUTES,
                      overrides=overrides or {})  # fmt: skip
    factory = SchemaFactory(catalog, Sender(BASE), environment="staging")
    created_by(http).factory = factory
    return factory


@pytest.mark.asyncio
async def test_should_send_the_everyday_body_when_the_scan_has_no_factory():
    app = StrictNotes()
    async with client(app) as http:
        created = await created_by(http).create("setup", session(http), NOTES, dict(_BENIGN))
    posts = [body for method, _, body in app.sent if method == "POST"]
    assert len(posts) == 1 and set(posts[0]) == set(_BENIGN)
    assert created.made is None and created.refused  # the strict application turned it down, as before


@pytest.mark.asyncio
async def test_should_create_on_a_validating_application_and_know_its_object():
    app = StrictNotes()
    async with client(app) as http:
        with_factory(http)
        ledger = created_by(http)
        created = await ledger.create("setup", session(http), NOTES, dict(_BENIGN))
        assert created.made is not None, created.why
        row = app.rows[created.made.rid]
        assert row["subject"] == created.made.tag and row["level"] in ("low", "high")
        assert await ledger.remove(created.made) and not app.rows


@pytest.mark.asyncio
async def test_should_keep_the_fields_a_check_sets_on_purpose():
    app = StrictNotes()
    async with client(app) as http:
        with_factory(http)
        await created_by(http).create("attack", session(http), NOTES, {**_BENIGN, "role": "admin"})
    first = next(body for method, _, body in app.sent if method == "POST")
    assert first.get("role") == "admin" and "comment" not in first


@pytest.mark.asyncio
async def test_should_fall_back_to_the_everyday_body_where_nothing_is_known():
    app = StrictNotes()
    async with client(app) as http:
        with_factory(http, shapes=[])
        await created_by(http).create("setup", session(http), NOTES, dict(_BENIGN))
    posts = [body for method, _, body in app.sent if method == "POST"]
    assert len(posts) == 1 and set(posts[0]) == set(_BENIGN)


@pytest.mark.asyncio
async def test_should_send_nothing_to_a_route_the_user_excluded():
    app = StrictNotes()
    excluded = {("POST", "/api/notes"): Override(method="POST", template="/api/notes", excluded=True)}
    async with client(app) as http:
        with_factory(http, overrides=excluded)
        ledger = created_by(http)
        created = await ledger.create("setup", session(http), NOTES, dict(_BENIGN))
    assert created.made is None and "excluded" in created.why
    assert not [1 for method, _, _ in app.sent if method == "POST"] and not ledger.pending


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["PUT", "PATCH"])
async def test_should_prove_a_cross_user_update_on_a_validating_application(method):
    app = StrictNotes(owner_only=False)  # anyone may change anyone's note
    async with client(app) as http:
        with_factory(http)
        owner, attacker = session(http, "a"), session(http, "b")
        result = await run_proof(
            cross_user_update_proof(NOTES, owner=owner, attacker=attacker, method=method)
        )
    assert result.outcome == "confirmed", result.reason
    writes = [body for verb, _, body in app.sent if verb == method]
    assert writes and all(set(body) <= set(_FIELDS) for body in writes)
    if method == "PATCH":
        assert all(len(body) == 1 for body in writes)  # only the field that changes


@pytest.mark.asyncio
async def test_should_not_prove_an_update_the_application_refuses():
    app = StrictNotes()
    async with client(app) as http:
        with_factory(http)
        owner, attacker = session(http, "a"), session(http, "b")
        result = await run_proof(
            cross_user_update_proof(NOTES, owner=owner, attacker=attacker, method="PATCH")
        )
    assert result.outcome != "confirmed"
