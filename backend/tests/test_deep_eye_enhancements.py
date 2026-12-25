"""Tests for the 5 Deep-Eye-inspired enhancements in FortKnoxx."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import httpx
import pytest

from engines.payloads.contextual_selector import detect_tech_stack, select_contextual_payloads
from engines.plugins import PluginRegistry
from engines.specialized.graphql_ws_scanner import GraphQLScanner
from exporters.html_report import render_html_report
from services.target_guard import TargetGuardError


@pytest.mark.asyncio
async def test_graphql_scanner(monkeypatch):
    def _public_dns(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("services.target_guard.socket.getaddrinfo", _public_dns)

    def gql_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if isinstance(body, dict) and "__schema" in body.get("query", ""):
            return httpx.Response(200, json={"data": {"__schema": {"types": []}}})
        if isinstance(body, list):
            return httpx.Response(200, json=[{"data": {"__typename": "Query"}}] * len(body))
        return httpx.Response(404)

    gql = GraphQLScanner()
    async with httpx.AsyncClient(transport=httpx.MockTransport(gql_handler)) as client:
        findings = await gql.scan("https://api.example.com/graphql", http_client=client)
    assert len(findings) == 2
    assert {f["category"] for f in findings} == {"graphql-introspection", "graphql-batching"}

    with pytest.raises(TargetGuardError):
        await gql.scan("http://169.254.169.254/graphql")


def test_contextual_payload_selector():
    stack = detect_tech_stack(
        headers={"Server": "uvicorn", "X-Powered-By": "FastAPI"},
        dependencies=["fastapi", "pymongo"],
    )
    assert "python" in stack
    assert "nosql" in stack
    payloads = select_contextual_payloads(stack)
    ids = {p["id"] for p in payloads}
    assert "ssti-jinja" in ids
    assert "nosql-1" in ids
    assert "proto-poll" not in ids


def test_render_html_report_escapes_xss():
    html_out = render_html_report(
        scan={"id": "s-1", "repo_id": "r-1", "status": "completed"},
        findings=[
            {
                "severity": "high",
                "title": "<script>alert(1)</script>",
                "owasp_category": "A03",
                "file_path": "app.py",
                "line_start": 10,
                "detected_by": "Semgrep",
                "adversarial_triage": {"verdict": "verified"},
            }
        ],
        coverage_ledger={"scan_completeness": "COMPLETE"},
    )
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "COMPLETE" in html_out


@pytest.mark.asyncio
async def test_plugin_registry_load_and_fault_isolation(tmp_path: Path):
    plugin_file = tmp_path / "custom_check.py"
    plugin_file.write_text(
        """
class CustomCheck:
    name = "custom-header-check"
    version = "0.1.0"
    capabilities = ["http"]
    async def run(self, target, config):
        return [{"title": "Missing CSP", "severity": "low"}]

PLUGIN = CustomCheck()
"""
    )

    class BrokenPlugin:
        name = "broken"
        version = "0.0.1"
        capabilities = ["http"]

        async def run(self, target: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:
            raise RuntimeError("boom")

    reg = PluginRegistry()
    assert reg.load_from_directory(tmp_path) == 1
    reg.register(BrokenPlugin())
    findings, runs = await reg.run_all({"url": "https://example.com"})
    assert len(findings) == 1
    assert findings[0]["title"] == "Missing CSP"
    assert any(r["name"] == "broken" and r["status"] == "failed" for r in runs)
