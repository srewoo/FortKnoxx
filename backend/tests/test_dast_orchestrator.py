"""Tests for DAST orchestrator and endpoint auto-discovery."""

from __future__ import annotations

import json
import socket
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from services.dast_orchestrator import discover_endpoints, run_dast_scan


class _MemCol:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def find(self, query=None, projection=None):
        docs = [dict(d) for d in self.docs]

        class _Cursor:
            async def to_list(self, _n=100):
                return docs

        return _Cursor()

    async def find_one(self, query=None, projection=None):
        return next((dict(d) for d in self.docs if all(d.get(k) == v for k, v in (query or {}).items())), None)

    async def insert_many(self, docs):
        self.docs.extend(dict(d) for d in docs)

    async def update_one(self, query, update):
        for d in self.docs:
            if d.get("id") == query.get("id"):
                d.update(update.get("$set", {}))


@pytest.mark.asyncio
async def test_discover_endpoints_and_run_dast_scan(monkeypatch):
    def _public_dns(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("services.target_guard.socket.getaddrinfo", _public_dns)

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(200, headers={"Server": "uvicorn"}, text="FastAPI app")
        if path == "/api/graphql":
            body = json.loads(request.content)
            if isinstance(body, dict) and "__schema" in body.get("query", ""):
                return httpx.Response(200, json={"data": {"__schema": {"types": []}}})
            return httpx.Response(200, json={"data": {"__typename": "Query"}})
        if path == "/openapi.json":
            return httpx.Response(200, json={"openapi": "3.1.0"})
        return httpx.Response(404)

    db = SimpleNamespace(
        scans=_MemCol(),
        vulnerabilities=_MemCol(),
        webhooks=_MemCol(),
    )
    db.scans.docs.append({"id": "scan-d1", "repo_id": "repo-1", "status": "queued"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        disc = await discover_endpoints("https://staging.example.com", http_client=client)
        assert "https://staging.example.com/api/graphql" in disc["graphql_urls"]
        assert "https://staging.example.com/openapi.json" in disc["openapi_urls"]

        res = await run_dast_scan(
            db,
            scan_id="scan-d1",
            repo_id="repo-1",
            target_url="https://staging.example.com",
            scan_type="dast",
            http_client=client,
        )

    assert res["status"] == "completed"
    assert res["findings_count"] >= 4  # 3 missing headers + 1 GraphQL introspection
    assert db.scans.docs[0]["status"] == "completed"
    assert db.scans.docs[0]["coverage_ledger"]["scan_completeness"] == "COMPLETE"


@pytest.mark.asyncio
async def test_dast_orchestrator_passes_auth_zap_and_schemathesis(monkeypatch):
    def _public_dns(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("services.target_guard.socket.getaddrinfo", _public_dns)
    seen_auth: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("Authorization"):
            seen_auth.append(request.headers["Authorization"])
        if request.url.path == "/openapi.json":
            return httpx.Response(200, json={"openapi": "3.1.0"})
        return httpx.Response(200, text="ok")

    class _FakeZap:
        async def scan_target(self, target_url, scan_type="baseline", api_spec_path=None, auth_config=None, seed_urls=None, seed_requests=None, enable_dom_xss=False, enable_beta_rules=False, may_write=True):
            assert may_write is True
            assert auth_config["bearer_token"] == "tok-xyz"
            assert api_spec_path == "https://staging.example.com/openapi.json"
            return [{"title": "ZAP Finding", "severity": "medium", "detected_by": "ZAP"}]

    class _FakeSchemathesis:
        async def scan_identities(self, repo_path, identities, base_url=None, spec_path=None):
            assert spec_path == "https://staging.example.com/openapi.json"
            assert identities == [{"name": "primary", "headers": {"Authorization": "Bearer tok-xyz"}}]
            return {
                "findings": [{"title": "Schema 500", "severity": "high", "detected_by": "Schemathesis",
                              "identity": "primary"}],
                "executability": {"primary": {"status": "completed", "operations": 2,
                                              "reached_2xx": 1, "ratio": 0.5}},
            }

    db = SimpleNamespace(scans=_MemCol(), vulnerabilities=_MemCol(), webhooks=_MemCol(), repositories=_MemCol())
    db.scans.docs.append({"id": "scan-auth", "repo_id": "repo-1", "status": "queued"})
    # ZAP imports a description only from a staging target whose control is proven (ADR-021).
    proof = {"host": "staging.example.com", "verified_at": datetime.now(UTC).isoformat()}
    db.repositories.docs.append(
        {"id": "repo-1", "target_url": "https://staging.example.com", "target_environment": "staging",
         "target_verification": proof})  # fmt: skip

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await run_dast_scan(
            db,
            scan_id="scan-auth",
            repo_id="repo-1",
            target_url="https://staging.example.com",
            auth_config={"bearer_token": "tok-xyz"},
            zap_scanner=_FakeZap(),
            schemathesis_scanner=_FakeSchemathesis(),
            http_client=client,
        )

    assert res["status"] == "completed"
    assert "Bearer tok-xyz" in seen_auth
    names = {r["name"] for r in res["coverage_ledger"]["scanners_executed"]}
    assert {"ZAP", "Schemathesis"}.issubset(names)


@pytest.mark.asyncio
async def test_concurrent_crawler_dedups_parameterized_urls_and_scales():
    from services.dast_orchestrator import crawl_same_origin

    links = "".join(
        f'<a href="/items?id={i}">Item {i}</a><a href="/page-{i}">P{i}</a>'
        for i in range(1, 60)
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text=links)
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<p>ok</p>")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        pages = await crawl_same_origin("https://app.example.com/", max_pages=100, concurrency=10, http_client=client)

    urls = [p["url"] for p in pages]
    item_urls = [u for u in urls if "/items?id=" in u]
    # 59 parameterized /items?id=* links collapse into 1 crawl; all 59 /page-* routes are crawled
    assert len(item_urls) == 1
    assert len(pages) == 61


def test_csrf_hint_only_for_post_forms_without_token():
    from services.dast_discovery import _post_form_without_csrf_token as f

    assert f('<form method="post" action="/profile"><input name="firstName"></form>')
    assert not f('<form method="get" role="search"><input name="q"></form>')
    assert not f('<form method="POST"><input type="hidden" name="_csrf" value="x"></form>')
    assert not f('<form action="/s"><input name="q"></form>')  # default method is GET


@pytest.mark.asyncio
async def test_run_dast_scan_invokes_nosql_jwt_and_write_probes(monkeypatch):
    import socket
    from types import SimpleNamespace

    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )

    called = {"nosql": False, "jwt": False, "write": False}

    class _P:
        def __init__(self, key, **kw):
            self.key = key

        async def probe(self, *a, **k):
            called[self.key] = True
            return [{"title": f"{self.key} finding", "severity": "high", "category": "DAST",
                     "url": "https://staging.example.com/x", "file_path": "/x", "detected_by": self.key,
                     "runtime_verified": True, "cwe": "CWE-943", "owasp_category": "A03"}]

    monkeypatch.setattr("engines.specialized.nosql_probe.NoSqlProbe",
                        lambda **kw: _P("nosql"), raising=True)
    monkeypatch.setattr("engines.specialized.jwt_probe.JwtProbe",
                        lambda **kw: _P("jwt"), raising=True)
    monkeypatch.setattr("engines.specialized.write_access_probe.WriteAccessProbe",
                        lambda **kw: _P("write"), raising=True)
    monkeypatch.setattr("engines.specialized.write_access_probe.collections_from_templates",
                        lambda t: ["/api/Feedbacks"], raising=True)

    async def _no_harvest(url, headers, client):
        return ["/api/Feedbacks", "/api/Feedbacks/{id}"]

    monkeypatch.setattr("services.dast_orchestrator._harvest_templates", _no_harvest)

    def handler(request):
        return httpx.Response(200, text="home")

    db = SimpleNamespace(scans=_MemCol(), vulnerabilities=_MemCol(), webhooks=_MemCol(), repositories=_MemCol())
    db.scans.docs.append({"id": "s-probes", "repo_id": "r1", "status": "queued"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await run_dast_scan(
            db, scan_id="s-probes", repo_id="r1", target_url="https://staging.example.com",
            auth_config={"bearer_token": "a.b.c"}, secondary_auth_config={"bearer_token": "b"},
            enable_nosql=True, enable_jwt_tampering=True, enable_write_access=True,
            http_client=client)
    assert called == {"nosql": True, "jwt": True, "write": True}
    stored = {f["detected_by"] for f in db.vulnerabilities.docs}
    assert {"nosql", "jwt", "write"} <= stored  # findings survived the evidence gate


def test_get_form_endpoints_builds_param_urls_and_skips_post_forms():
    from services.dast_discovery import _get_form_endpoints

    html = ('<form action="/allocations/2" method="get"><input name="threshold"></form>'
            '<form action="/profile" method="post"><input name="firstName"></form>')
    urls = _get_form_endpoints("http://app/dashboard", html)
    assert urls == ["http://app/allocations/2?threshold=1"]


@pytest.mark.asyncio
@pytest.mark.parametrize(("flag", "runs"), [("graphql_checks", True), ("", False)])
async def test_graphql_proof_suite_is_experimental(monkeypatch, flag, runs):
    """ADR-014: the richer GraphQL checks run in a scan only with FORTKNOXX_EXPERIMENTAL=graphql_checks."""
    import services.dast_orchestrator as orch

    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", flag)
    monkeypatch.setattr("services.target_guard.socket.getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", a[1]))])
    called = []

    async def suite(*args, **kwargs):
        called.append(True)
        return []

    monkeypatch.setattr(orch, "run_graphql_suite", suite)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/graphql":
            return httpx.Response(200, json={"data": {"__typename": "Query"}})
        return httpx.Response(200, text="<html>app</html>")

    db = SimpleNamespace(scans=_MemCol(), vulnerabilities=_MemCol(), webhooks=_MemCol(), repositories=_MemCol())
    db.scans.docs.append({"id": "g1", "repo_id": "r", "status": "queued"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await run_dast_scan(db, scan_id="g1", repo_id="r", target_url="https://staging.example.com",
                            auth_config={"bearer_token": "t"}, http_client=client)
    assert bool(called) is runs


@pytest.mark.asyncio
async def test_graphql_access_tests_that_did_not_run_are_not_reported_as_completed(monkeypatch):
    import services.dast_orchestrator as orch

    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "graphql_checks")
    monkeypatch.setattr("services.target_guard.socket.getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", a[1]))])

    async def suite(*args, report=None, **kwargs):
        report.update(status="not_run", reason="Some test users were not signed in.", warnings=["ann: no"])
        return []

    monkeypatch.setattr(orch, "run_graphql_suite", suite)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/graphql":
            return httpx.Response(200, json={"data": {"__typename": "Query"}})
        return httpx.Response(200, text="<html>app</html>")

    db = SimpleNamespace(scans=_MemCol(), vulnerabilities=_MemCol(), webhooks=_MemCol(), repositories=_MemCol())
    db.scans.docs.append({"id": "g2", "repo_id": "r", "status": "queued"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await run_dast_scan(db, scan_id="g2", repo_id="r", target_url="https://staging.example.com",
                                     auth_config={"bearer_token": "t"}, http_client=client)
    assert result["status"] == "partial"
    run = next(r for r in result["coverage_ledger"]["scanners_failed_or_skipped"] if r["name"] == "GraphQLScanner")
    assert run["status"] == "partial" and run["error"] == "Some test users were not signed in."
