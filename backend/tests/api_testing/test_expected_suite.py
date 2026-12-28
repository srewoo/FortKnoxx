"""The declaration in a whole access suite: off by default, applied only from the active version."""

from __future__ import annotations

import asyncio

import pytest

from engines.api_testing.scan_access import run_access_suite
from services import access_policy_store as store
from tests.api.memdb import MemDB
from tests.api_testing.fake_app import FakeApp
from tests.api_testing.test_access_runner import ROUTES, A, B, _client

SIGNED_IN = {
    "roles": [{"name": "user"}],
    "rules": [{"method": "GET", "path": "/api/Notes/{id}", "audience": "signed_in"}],
}


def _db(pointer=None, document=None):
    db = MemDB()
    db.repositories.docs.append({"id": "r1", **({store.POINTER: pointer} if pointer else {})})
    db.scans.docs.append({"id": "s1", "repo_id": "r1"})
    db.api_code_routes.docs += [
        {"repo_id": "r1", "method": m, "template": t, "guards": []} for m, t in ROUTES
    ]
    if document:
        db[store.VERSIONS].docs.append({"repo_id": "r1", "number": pointer, "document": document})
    return db


def _suite(db, mode="bola_read"):
    async def go():
        app = FakeApp(mode)
        async with _client(app) as client:
            for token in ("tA", "tB"):
                await client.post("https://app.test/api/Notes", json={"comment": "x"},
                                  headers={"Authorization": f"Bearer {token}"})  # fmt: skip
            return await run_access_suite(
                db, repo_id="r1", repo_path=None, scan_id="s1", base_url="https://app.test",
                http_client=client, primary_auth=dict(A), secondary_auth=dict(B),
            )  # fmt: skip

    return asyncio.run(go())


def _reads(out):
    return [f for f in out["findings"] if f.get("test_id") in ("FK-BL001", "FK-BL002", "FK-BL003")]


@pytest.fixture
def feature_on(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "access_policy")


def test_should_ignore_a_stored_declaration_while_the_feature_is_off_and_say_so(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    db = _db(pointer=1, document=SIGNED_IN)
    out = _suite(db)
    assert _reads(out)  # judged as before
    expected = out["summary"]["expected_access"]
    assert expected == {
        "basis": "inferred",
        "feature": "off",
        "policy_number": None,
        "declaration_stored": True,
    }
    assert db[store.RESULTS].docs == []


def test_should_record_what_was_seen_and_change_nothing_when_nothing_is_declared(feature_on):
    db = _db()
    out = _suite(db)
    assert _reads(out)
    assert out["summary"]["expected_access"]["basis"] == "inferred"
    rows = db[store.RESULTS].docs
    assert rows and {row["kind"] for row in rows} == {"undeclared"}
    assert all(row["repo_id"] == "r1" and row["scan_id"] == "s1" for row in rows)


def test_should_apply_the_active_version_and_name_it(feature_on):
    db = _db(pointer=2, document=SIGNED_IN)
    out = _suite(db)
    assert _reads(out) == []
    expected = out["summary"]["expected_access"]
    assert (expected["basis"], expected["policy_number"]) == ("declared", 2)
    assert expected["suppressed"] >= 1
    assert any(row["kind"] == "as_declared" for row in db[store.RESULTS].docs)


def test_should_report_unguarded_routes_as_leads_with_an_outcome(feature_on):
    out = _suite(_db())
    leads = out["summary"]["expected_access"]["route_leads"]
    assert leads["total"] == len(ROUTES)
    by_route = {(row["method"], row["template"]): row["outcome"] for row in leads["items"]}
    assert by_route[("GET", "/api/Notes/{id}")] == "confirmed"


def test_should_fail_the_access_tests_when_the_named_version_is_missing(feature_on):
    out = _suite(_db(pointer=9))
    assert out["status"] == "failed" and "version 9" in out["reason"]
    assert out["findings"] == []


def test_should_fail_them_when_the_named_version_no_longer_validates(feature_on):
    out = _suite(_db(pointer=1, document={"rules": [{"method": "GET", "path": "x", "audience": "owner"}]}))
    assert out["status"] == "failed" and "no longer validates" in out["reason"]
