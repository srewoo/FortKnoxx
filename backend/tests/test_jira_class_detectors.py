"""Tests for Jira.csv vulnerability classes: CORS reflection, MultiRoleProber, and Attack Chains."""

from __future__ import annotations

import socket
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from engines.specialized.multi_role_probe import MultiRoleProber
from services.attack_chain import correlate_attack_chains
from services.dast_orchestrator import run_dast_scan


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
        return next((dict(d) for d in self.docs if d.get("id") == (query or {}).get("id")), None)

    async def insert_many(self, docs):
        self.docs.extend(dict(d) for d in docs)

    async def update_one(self, query, update):
        for d in self.docs:
            if d.get("id") == query.get("id"):
                d.update(update.get("$set", {}))


@pytest.mark.asyncio
async def test_cors_reflection_and_multi_role_prober(monkeypatch):
    def _public_dns(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("services.target_guard.socket.getaddrinfo", _public_dns)

    def handler(request: httpx.Request) -> httpx.Response:
        origin = request.headers.get("Origin")
        if request.url.path == "/" and origin:
            return httpx.Response(
                200,
                headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                    "Set-Cookie": "sid=abc; SameSite=None; Secure",
                },
                text="ok",
            )
        if request.url.path == "/api/admin/tenants":
            # Both anon and Tenant B get identical 200 payload -> unauth + cross-tenant IDOR
            return httpx.Response(200, json={"tenant": "acme", "secrets": ["k1"]})
        return httpx.Response(200, text="ok")

    db = SimpleNamespace(scans=_MemCol(), vulnerabilities=_MemCol(), webhooks=_MemCol())
    db.scans.docs.append({"id": "scan-jira", "repo_id": "r1", "status": "queued"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await run_dast_scan(
            db,
            scan_id="scan-jira",
            repo_id="r1",
            target_url="https://staging.example.com",
            auth_config={"bearer_token": "tenant-a"},
            secondary_auth_config={"bearer_token": "tenant-b"},
            probe_paths=["/api/admin/tenants"],
            http_client=client,
        )

    cats = {f["category"] for f in db.vulnerabilities.docs}
    assert "cors-reflection" in cats
    assert "unauthenticated-access" in cats
    assert "cross-tenant-idor" in cats
    assert any("SameSite=None" in f["title"] for f in db.vulnerabilities.docs)
    assert res["attack_chains"]


@pytest.mark.asyncio
async def test_multi_role_prober_isolated_tenant_does_not_flag(monkeypatch):
    def _public_dns(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("services.target_guard.socket.getaddrinfo", _public_dns)

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization")
        if not auth:
            return httpx.Response(401)
        if auth == "Bearer tenant-a":
            return httpx.Response(200, json={"tenant": "a"})
        return httpx.Response(403)

    prober = MultiRoleProber()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        findings = await prober.probe(
            "https://staging.example.com",
            paths=["/api/private"],
            primary_auth={"bearer_token": "tenant-a"},
            secondary_auth={"bearer_token": "tenant-b"},
            http_client=client,
        )
    assert findings == []


def test_correlate_attack_chains_links_secret_and_unauth_rce():
    findings = [
        {"id": "f1", "detected_by": "Gitleaks", "category": "secret", "title": "AES key in git", "cwe": "CWE-798"},
        {"id": "f2", "detected_by": "MultiRoleProber", "category": "unauthenticated-access", "title": "Unauth route", "cwe": "CWE-306"},
        {"id": "f3", "detected_by": "Bandit", "category": "deserialization", "title": "Pickle RCE", "cwe": "CWE-502"},
    ]
    chains = correlate_attack_chains(findings)
    chain_ids = {c["chain_id"] for c in chains}
    assert "chain-cred-to-access" in chain_ids
    assert "chain-unauth-to-exec" in chain_ids
    assert all(c["chain_risk"] == "critical" for c in chains)
