"""Coverage ledger v2 (task 2.3) and API catalogue gap classes (task 2.5)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import httpx
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from api import deps
from api.routes import catalog as catalog_routes
from engines.api_testing.egress import EgressPolicy
from engines.api_testing.http import build_client
from engines.api_testing.ledger import ATTACK_CLASSES, RequestLedger, attack_context, heuristic_template
from services.api_catalog import build_catalog, normalise
from services.api_specs import spec_operations
from services.coverage_ledger import persist_route_coverage, route_coverage_report
from tests.api.memdb import MemDB


def _send(ledger: RequestLedger, calls: list[tuple[str, str, str | None, str | None]]) -> None:
    policy = EgressPolicy(scan_id="s1", allowed_hosts={"app.test"}, resolver=lambda h, p: ["93.184.216.34"],
                          rate_per_s=1000, burst=1000)

    async def go():
        async with build_client(policy, inner=httpx.MockTransport(lambda r: httpx.Response(200)),
                                ledger=ledger) as client:
            for method, path, cls, ident in calls:
                with attack_context(cls, ident):
                    await client.request(method, f"https://app.test{path}")

    asyncio.run(go())


def test_should_build_ledger_rows_from_requests_actually_sent():
    ledger = RequestLedger(known_templates=["/api/users/{userId}", "/api/users/me"])
    _send(ledger, [("GET", "/api/users/7", "authz_read", "alice"),
                   ("GET", "/api/users/8", "authz_read", "bob"),
                   ("GET", "/api/users/me", None, "alice"),
                   ("DELETE", "/api/orders/5f2b9c1e2a3b4c5d6e7f8a9b", "authz_write", "bob")])
    rows = {(r["method"], r["template"]): r for r in ledger.snapshot()}
    assert set(rows) == {("GET", "/api/users/{userId}"), ("GET", "/api/users/me"), ("DELETE", "/api/orders/{id}")}
    users = rows[("GET", "/api/users/{userId}")]
    assert users["requests"] == 2 and users["identities"] == ["alice", "bob"]
    assert users["attack_classes"] == ["authz_read"]
    assert rows[("GET", "/api/users/me")]["attack_classes"] == ["discovery"]  # untagged → discovery


def test_should_templatize_ids_heuristically_when_no_template_is_known():
    assert heuristic_template("/a/123/b/0b6f3c2e-1d2a-4f5b-8c9d-0e1f2a3b4c5d") == "/a/{id}/b/{id}"


def test_should_merge_scans_and_report_untested_routes_and_classes():
    db = MemDB()
    ledger = RequestLedger(known_templates=["/api/users/{id}"])
    _send(ledger, [("GET", "/api/users/1", "authz_read", "alice")])
    second = RequestLedger(known_templates=["/api/users/{id}"])
    _send(second, [("GET", "/api/users/2", "injection_sql", "bob")])

    async def go():
        await persist_route_coverage(db, "r1", "scan-1", ledger.snapshot())
        await persist_route_coverage(db, "r1", "scan-2", second.snapshot())
        known = [("GET", "/api/users/{userId}"), ("POST", "/api/orders"), ("ANY", "/health")]
        return await route_coverage_report(db, "r1", known, attack_classes=ATTACK_CLASSES)

    report = asyncio.run(go())
    (row,) = db.coverage_routes.docs
    assert row["attack_classes"] == ["authz_read", "injection_sql"] and row["requests"] == 2
    assert row["identities"] == ["alice", "bob"]
    assert report["not_tested"] == ["ANY /health", "POST /api/orders"]  # {userId} ≡ {id}
    assert "authz_write" in report["classes_never_tried"]


# ---- catalogue -------------------------------------------------------------------

def _seed_catalog(db: MemDB) -> None:
    recent = datetime.now(UTC).isoformat()
    old = (datetime.now(UTC) - timedelta(days=90)).isoformat()
    for t in ("/spec/a", "/spec/b", "/spec/c", "/both/{id}"):
        db.api_spec_routes.docs.append({"repo_id": "r1", "method": "GET", "template": t})
    for t in ("/code/a", "/code/b", "/code/c", "/both/{bothId}"):
        db.api_code_routes.docs.append({"repo_id": "r1", "method": "GET", "template": t, "file": "app.js", "line": 1})
    for t, when in (("/spec/c", recent), ("/code/c", recent), ("/both/{id}", old)):
        db.coverage_routes.docs.append({"repo_id": "r1", "method": "GET", "template": t, "last_tested": when,
                                        "attack_classes": ["authz_read"], "requests": 1})


def test_should_classify_orphan_undocumented_and_untested():
    db = MemDB()
    _seed_catalog(db)
    catalog = asyncio.run(build_catalog(db, "r1"))
    gaps = {e["template"]: e["gaps"] for e in catalog["endpoints"]}
    assert gaps["/spec/a"] == ["orphan"] and gaps["/spec/b"] == ["orphan"]
    assert gaps["/spec/c"] == []  # in spec, tested recently
    assert gaps["/code/a"] == ["orphan", "undocumented"] and gaps["/code/c"] == ["undocumented"]
    both = next(e for e in catalog["endpoints"] if normalise(e["template"]) == "/both/{id}")
    assert both["gaps"] == ["untested"] and both["sources"] == ["code", "spec"]
    assert catalog["counts"] == {"orphan": 4, "undocumented": 3, "untested": 1}


def test_should_not_call_routes_undocumented_when_repo_has_no_spec():
    db = MemDB()
    db.api_code_routes.docs.append({"repo_id": "r1", "method": "GET", "template": "/x"})
    (entry,) = asyncio.run(build_catalog(db, "r1"))["endpoints"]
    assert entry["gaps"] == ["orphan"]


def test_should_read_openapi_and_swagger_operations():
    assert spec_operations({"paths": {"/u/{id}": {"get": {}, "parameters": []}}}) == [("GET", "/u/{id}")]
    assert spec_operations({"basePath": "/v2", "paths": {"/p": {"post": {}}}}) == [("POST", "/v2/p")]


def test_catalog_route_is_scoped_and_404s_unknown_repo():
    db = MemDB()
    _seed_catalog(db)
    db.repositories.docs.append({"id": "r1"})
    app = FastAPI()
    router = APIRouter(prefix="/api")
    router.include_router(catalog_routes.router)
    app.include_router(router)
    app.dependency_overrides[deps.get_db] = lambda: db
    client = TestClient(app)
    assert client.get("/api/repositories/r1/catalog").json()["total"] == 7
    assert client.get("/api/repositories/nope/catalog").status_code == 404
    assert "not_tested" in client.get("/api/repositories/r1/coverage").json()
