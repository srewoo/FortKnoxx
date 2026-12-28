"""When a live scan gets a request factory: only switched on, and only for a labelled test target."""

from __future__ import annotations

import pytest

from engines.api_testing.builder.model import Source
from engines.api_testing.created import created_by
from engines.specialized.write_access_probe import _BENIGN
from services import request_factory, request_shapes
from tests.api.memdb import MemDB
from tests.api_testing.builder_kit import BASE, client, session
from tests.api_testing.test_built_wiring import NOTES, ROUTES, SHAPES, StrictNotes


async def _db(environment: str | None = "staging", shapes=SHAPES) -> MemDB:
    db = MemDB()
    repo = {"id": "r", "target_url": BASE} | ({"target_environment": environment} if environment else {})
    await db.repositories.insert_one(repo)
    await request_shapes.save_shapes(db, "r", Source.SPEC, list(shapes))
    return db


async def _attach(db, http):
    return await request_factory.attach(db, http, repo_id="r", base_url=BASE, routes=ROUTES)


@pytest.mark.asyncio
async def test_should_build_nothing_unless_switched_on(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    async with client(StrictNotes()) as http:
        why = await _attach(await _db(), http)
        assert why["status"] == "off" and created_by(http).factory is None


@pytest.mark.asyncio
@pytest.mark.parametrize("environment", ["production", None, "prod-like"])
async def test_should_build_nothing_for_a_target_not_labelled_as_a_test_target(monkeypatch, environment):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "request_builder")
    async with client(StrictNotes()) as http:
        why = await _attach(await _db(environment), http)
        assert why["status"] == "not_used" and "labelled" in why["reason"]
        assert created_by(http).factory is None


@pytest.mark.asyncio
async def test_should_say_so_when_nothing_is_known_about_the_routes(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "request_builder")
    async with client(StrictNotes()) as http:
        why = await _attach(await _db(shapes=[]), http)
        assert why["status"] == "not_used" and created_by(http).factory is None


@pytest.mark.asyncio
async def test_should_report_and_store_what_was_built_and_what_was_not(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "request_builder")
    db, app = await _db(), StrictNotes()
    async with client(app) as http:
        assert await _attach(db, http) == {}
        ledger = created_by(http)
        made = (await ledger.create("setup", session(http), NOTES, dict(_BENIGN))).made
        await ledger.create("setup", session(http), f"{BASE}/api/unknown", dict(_BENIGN))
        assert made is not None
        done = await request_factory.finish(db, http, repo_id="r", scan_id="s")
        assert ledger.factory is None  # nothing built after the scan ended
    assert done["status"] == "used" and done["operations_built"] == 1
    assert {"method": "POST", "template": "/api/unknown", "reason": "no_shape"} in done["not_built"]
    stored = await db.api_request_attempts.find({"scan_id": "s"}).to_list(10)
    assert {(d["template"], d["status_kind"]) for d in stored} == {
        ("/api/notes", "built"), ("/api/unknown", "not_run")}  # fmt: skip
    assert "fortknoxx-probe" not in str(done) and "fortknoxx-probe" not in str(stored)


@pytest.mark.asyncio
async def test_should_finish_quietly_when_no_factory_was_attached():
    async with client(StrictNotes()) as http:
        assert await request_factory.finish(MemDB(), http, repo_id="r", scan_id="s") == {}
