"""Declared-path probe findings go through the proof protocol like every other one."""

from __future__ import annotations

import asyncio
import json
import socket
from types import SimpleNamespace

import httpx
import pytest

from engines.api_testing.probe_confirm import confirm_probe_findings
from engines.specialized.multi_role_probe import MultiRoleProber
from services.dast_orchestrator import run_dast_scan
from tests.api_testing.board_app import A, B
from tests.test_dast_orchestrator import _MemCol

GRAPHIQL = "<html><head><title>GraphiQL</title></head><body><div id='graphiql'></div></body></html>"


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )


def _findings(handler, path):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            found = await MultiRoleProber().probe(
                "https://app.example.com", paths=[path], primary_auth=A, secondary_auth=B, http_client=client
            )
            return await confirm_probe_findings(found, client, A, B)

    return asyncio.run(go())


def _app(path, *, open_to_anyone=False, body=None):
    def handler(request):
        if request.url.path != path:
            return httpx.Response(404, json={"error": "not found"})
        if not open_to_anyone and not request.headers.get("Authorization"):
            return httpx.Response(401, json={"error": "sign in"})
        if isinstance(body, str):
            return httpx.Response(200, text=body)
        return httpx.Response(200, json=body or {"invoices": [{"id": "7", "total": 420}]})

    return handler


def _proven(found):
    return [f for f in found if f.get("runtime_verified") or f["severity"] in ("high", "critical")]


def test_should_report_a_public_graphql_page_as_information_only():
    found = _findings(_app("/graphql", open_to_anyone=True, body=GRAPHIQL), "/graphql")
    assert found and not _proven(found)


def test_should_only_ask_for_review_when_two_users_receive_the_same_data():
    found = _findings(_app("/api/invoices"), "/api/invoices")
    assert [f["category"] for f in found] == ["cross-tenant-idor"]
    assert not _proven(found) and found[0]["triage_tier"] == "needs_review"


def test_should_still_prove_a_declared_path_that_serves_its_data_without_login():
    found = _findings(_app("/api/invoices", open_to_anyone=True), "/api/invoices")
    anon = [f for f in found if f["category"] == "unauthenticated-access"]
    assert anon and anon[0]["proof_outcome"] == "confirmed" and anon[0]["severity"] == "high"


def test_should_raise_no_high_finding_for_a_public_graphiql_page_in_a_live_scan():
    def handler(request):
        if request.url.path.endswith("/graphql"):
            if request.method == "POST":
                body = json.loads(request.content)
                if isinstance(body, dict) and "__schema" in body.get("query", ""):
                    return httpx.Response(200, json={"data": {"__schema": {"types": []}}})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})
            return httpx.Response(200, text=GRAPHIQL)
        return httpx.Response(404)

    db = SimpleNamespace(
        scans=_MemCol(), vulnerabilities=_MemCol(), webhooks=_MemCol(), repositories=_MemCol()
    )
    db.scans.docs.append({"id": "scan-g", "repo_id": "r", "status": "queued"})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await run_dast_scan(
                db,
                scan_id="scan-g",
                repo_id="r",
                target_url="https://staging.example.com",
                auth_config=A,
                secondary_auth_config=B,
                http_client=client,
            )

    assert asyncio.run(go())["status"] == "completed"
    access = [f for f in db.vulnerabilities.docs if f.get("cwe") in ("CWE-306", "CWE-639")]
    assert not _proven(access), access
