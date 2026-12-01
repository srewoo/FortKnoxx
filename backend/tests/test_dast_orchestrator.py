"""Tests for DAST orchestrator and endpoint auto-discovery."""

from __future__ import annotations

import json
import socket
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
        async def scan_target(self, target_url, scan_type="baseline", api_spec_path=None, auth_config=None):
            assert auth_config["bearer_token"] == "tok-xyz"
            assert api_spec_path == "https://staging.example.com/openapi.json"
            return [{"title": "ZAP Finding", "severity": "medium", "detected_by": "ZAP"}]

    class _FakeSchemathesis:
        async def scan(self, repo_path, base_url=None, spec_path=None):
            assert spec_path == "https://staging.example.com/openapi.json"
            return [{"title": "Schema 500", "severity": "high", "detected_by": "Schemathesis"}]

    db = SimpleNamespace(scans=_MemCol(), vulnerabilities=_MemCol(), webhooks=_MemCol())
    db.scans.docs.append({"id": "scan-auth", "repo_id": "repo-1", "status": "queued"})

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
