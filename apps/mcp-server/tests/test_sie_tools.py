"""SIE spec §8 tools, resources and prompts added in sie_tools."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import httpx
import pytest
from mcp.types import CallToolRequest, CallToolRequestParams, ListResourceTemplatesRequest

from fortknoxx_mcp import sie_tools
from fortknoxx_mcp.api_client import ApiClient
from fortknoxx_mcp.config import Settings
from fortknoxx_mcp.server import build_server


def _settings() -> Settings:
    return Settings(api_base="http://api.test", pat="pat-123", request_timeout_s=5.0, log_level="INFO")


@pytest.mark.asyncio
async def test_category_tools_send_category_and_profile_query_params():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"scan_id": "s-1", "status": "queued"})

    api = ApiClient(_settings())
    api._client = httpx.AsyncClient(base_url="http://api.test", transport=httpx.MockTransport(handler))
    await sie_tools.call_tool(api, "fortknoxx.scan_secrets", {"repo_id": "r-1"})
    await sie_tools.call_tool(api, "fortknoxx.scan_repository", {"repo_id": "r-1", "profile": "quick"})
    assert seen[0].url.params["categories"] == "secrets"
    assert seen[1].url.params["profile"] == "quick"
    await api.aclose()


@pytest.mark.asyncio
async def test_unknown_tool_and_resource_fall_through_to_server():
    api = ApiClient(_settings())
    assert await sie_tools.call_tool(api, "fortknoxx.scan_repo", {}) is None
    assert await sie_tools.read_resource(api, "fortknoxx://standards/wstg") is None
    assert sie_tools.get_prompt("pentest_staging_playbook", {}) is None


def test_explain_finding_is_deterministic_and_flags_kev():
    finding = {
        "title": "Log4Shell",
        "severity": "critical",
        "cwe": "CWE-502",
        "owasp_category": "A06",
        "file_path": "pom.xml",
        "line_start": 0,
        "detected_by": "Trivy",
        "kev": True,
        "cve_id": "CVE-2021-44228",
        "risk_score": 96,
        "description": "JNDI lookup RCE",
        "fix_recommendation": "Upgrade log4j-core to 2.17.1",
    }
    text = sie_tools.explain(finding)
    assert "CISA Known Exploited" in text and "2.17.1" in text and "96/100" in text
    assert text == sie_tools.explain(dict(finding))  # same input, same output: no model call


@pytest.mark.asyncio
async def test_generate_report_combines_gate_coverage_and_risks():
    api = ApiClient(_settings())
    api.get_release_gate = AsyncMock(
        return_value={
            "passed": False,
            "scan_status": "partial",
            "breach_count": 1,
            "exempted_count": 2,
            "reasons": ["Scan status is partial"],
        }
    )
    api.get_scan_coverage = AsyncMock(
        return_value={"scanners_executed": [{"name": "semgrep"}], "scanners_failed_or_skipped": [{"name": "trivy"}]}
    )
    api.prioritize_findings = AsyncMock(
        return_value={"data": [{"id": "f1", "title": "SQLi", "severity": "high", "risk_score": 88, "kev": False}]}
    )
    report = await sie_tools.call_tool(api, "fortknoxx.generate_security_report", {"scan_id": "s-1"})
    assert "Gate: FAIL" in report and "Missing/failed: trivy" in report and "[88] HIGH" in report


@pytest.mark.asyncio
async def test_server_routes_new_tools_templates_and_prompts():
    server, api = build_server(_settings())
    api.get_scan = AsyncMock(
        return_value={
            "id": "s-1",
            "status": "partial",
            "access_token": "x",
            "status_reasons": [{"scanner": "trivy", "reason": "failed"}],
        }
    )
    call = server.request_handlers[CallToolRequest]
    res = await call(
        CallToolRequest(params=CallToolRequestParams(name="fortknoxx.get_scan_status", arguments={"scan_id": "s-1"}))
    )
    body = json.loads(res.root.content[0].text)
    assert body["status"] == "partial" and "access_token" not in body

    templates = await server.request_handlers[ListResourceTemplatesRequest](ListResourceTemplatesRequest())
    uris = {t.uriTemplate for t in templates.root.resourceTemplates}
    assert "fortknoxx://scans/{scan_id}/summary" in uris
    prompt = sie_tools.get_prompt("investigate_vulnerability", {"vulnerability_id": "v-9"})
    assert "`v-9`" in prompt.messages[0].content.text
    await api.aclose()
