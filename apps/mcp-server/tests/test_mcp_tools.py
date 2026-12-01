"""Tests for FortKnoxx MCP tools, policy gate, and CLI transport flags."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import httpx
import pytest

from fortknoxx_mcp.cli import parse_args
from fortknoxx_mcp.config import Settings
from fortknoxx_mcp.server import (
    _handle_policy_check,
    _handle_suggest_fix,
    build_http_app,
    build_server,
)


def _settings() -> Settings:
    return Settings(api_base="http://api.test", pat="pat-123", request_timeout_s=5.0, log_level="INFO")


@pytest.mark.asyncio
async def test_list_tools_exposes_15_tools_and_excludes_suppress_finding():
    server, api = build_server(_settings())
    from mcp.types import ListPromptsRequest, ListToolsRequest

    handler = server.request_handlers[ListToolsRequest]
    res = await handler(ListToolsRequest())
    names = {t.name for t in res.root.tools}
    assert len(names) == 16
    assert "fortknoxx.suppress_finding" not in names
    assert "fortknoxx.run_nuclei" in names
    assert "fortknoxx.get_html_report" in names
    assert "fortknoxx.get_attack_chains" in names

    prompt_handler = server.request_handlers[ListPromptsRequest]
    prompts_res = await prompt_handler(ListPromptsRequest())
    prompt_names = {p.name for p in prompts_res.root.prompts}
    assert "pentest_staging_playbook" in prompt_names
    assert "security_review_repository" in prompt_names
    assert "wstg_assessment_playbook" in prompt_names

    from mcp.types import ListResourcesRequest

    res_handler = server.request_handlers[ListResourcesRequest]
    res_list = await res_handler(ListResourcesRequest())
    uris = {str(r.uri) for r in res_list.root.resources}
    assert "fortknoxx://standards/wstg" in uris
    await api.aclose()


@pytest.mark.asyncio
async def test_policy_check_fails_closed_on_partial_scan():
    _, api = build_server(_settings())
    api.get_active_policies = AsyncMock(
        return_value={"fail_on_severities": ["critical"], "require_all_scanners": True}
    )
    api.get_scan_coverage = AsyncMock(
        return_value={
            "scan_completeness": "PARTIAL",
            "scanners_failed_or_skipped": [{"name": "ZAP"}],
        }
    )
    api.list_findings = AsyncMock(return_value=[])

    out = json.loads(await _handle_policy_check(api, "scan-1"))
    assert out["passed"] is False
    assert out["scan_completeness"] == "PARTIAL"
    assert any("PARTIAL" in r for r in out["reasons"])
    await api.aclose()


@pytest.mark.asyncio
async def test_policy_check_passes_when_complete_and_no_breaches():
    _, api = build_server(_settings())
    api.get_active_policies = AsyncMock(
        return_value={"fail_on_severities": ["critical", "high"], "require_all_scanners": True}
    )
    api.get_scan_coverage = AsyncMock(return_value={"scan_completeness": "COMPLETE"})
    api.list_findings = AsyncMock(return_value=[{"severity": "low"}])

    out = json.loads(await _handle_policy_check(api, "scan-2"))
    assert out["passed"] is True
    assert out["breach_count"] == 0
    await api.aclose()


@pytest.mark.asyncio
async def test_suggest_fix_prefers_autofix_unified_diff():
    _, api = build_server(_settings())
    api.request_autofix = AsyncMock(
        return_value={"diff": "--- a/app.py\n+++ b/app.py", "applies_cleanly": True, "cached": False}
    )
    api.request_ai_fix = AsyncMock()

    out = await _handle_suggest_fix(api, {"vulnerability_id": "v-1"})
    assert "applies_cleanly: True" in out
    assert "--- a/app.py" in out
    api.request_ai_fix.assert_not_called()
    await api.aclose()


@pytest.mark.asyncio
async def test_suggest_fix_falls_back_to_ai_fix_on_400():
    _, api = build_server(_settings())
    req = httpx.Request("POST", "http://api.test/api/autofix")
    resp = httpx.Response(400, request=req)
    api.request_autofix = AsyncMock(side_effect=httpx.HTTPStatusError("bad", request=req, response=resp))
    api.request_ai_fix = AsyncMock(return_value={"recommendation": "Use parameterized queries."})

    out = await _handle_suggest_fix(api, {"vulnerability_id": "v-1"})
    assert "Use parameterized queries." in out
    await api.aclose()


def test_cli_parses_http_transport_flags():
    args = parse_args(["--transport", "http", "--host", "0.0.0.0", "--port", "9090"])
    assert args.transport == "http"
    assert args.host == "0.0.0.0"
    assert args.port == 9090


def test_build_http_app_mounts_sse_routes():
    app = build_http_app(_settings())
    paths = {r.path for r in app.routes}
    assert "/sse" in paths
    assert "/messages" in paths
