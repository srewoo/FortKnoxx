"""Every MCP tool and resource against the real FortKnoxx API, in process.

The MCP server and the API are released together but written apart: a mocked
backend accepted ``changed_files`` for months while the real one refused every
diff scan. Here the requests go through the real routes, validation and
authorisation. Only the database is in memory, and nothing that would start a
scan, a clone or a model call is allowed to run.
"""

from __future__ import annotations

import os
import socket
from datetime import UTC, datetime
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from mcp.types import (
    CallToolRequest,
    CallToolRequestParams,
    ListResourcesRequest,
    ListResourceTemplatesRequest,
    ListToolsRequest,
    ReadResourceRequest,
    ReadResourceRequestParams,
)

BACKEND = Path(__file__).resolve().parents[3] / "backend"
sys.path.append(str(BACKEND))
for name in ("fastapi", "motor", "dotenv"):
    pytest.importorskip(name)
os.environ.setdefault("MONGO_URL", "mongodb://localhost:27017")
os.environ.setdefault("DB_NAME", "fortknoxx_test")

from fortknoxx_mcp.config import Settings  # noqa: E402
from fortknoxx_mcp.server import build_server  # noqa: E402

TOKEN = "unit-test-operator-token-0123456789"
DIFF = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-eval(input())\n+int(input())\n"
VALUES = {
    "repo_id": "repo-1",
    "scan_id": "scan-1",
    "vulnerability_id": "vuln-1",
    "finding_ids": ["vuln-1"],
    "profile": "quick",
    "branch": "feature",
    "name": "fortknoxx-jwt-review",
    "rule_id": "FKX-GHA-004",
}


@pytest.fixture
def db(monkeypatch, tmp_path):
    from api import deps
    from api.routes import autofix, live_scans, scan_start, scans
    from auth import api_auth
    from db_client.tenant_scope import TenantDatabase
    from settings.git_integration import GitIntegrationService

    from tests.api.memdb import MemDB

    monkeypatch.setenv("FORTKNOXX_API_TOKENS", TOKEN)
    monkeypatch.delenv("FORTKNOXX_AUTH_DISABLED", raising=False)
    api_auth.configured_token_hashes.cache_clear()
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    # Accepted requests must not turn into traffic, clones or model calls.
    monkeypatch.setattr(live_scans.live_jobs, "start", AsyncMock())
    monkeypatch.setattr(live_scans, "run_dast_scan", AsyncMock())
    monkeypatch.setattr(scans, "execute_non_destructive_verification", AsyncMock())
    monkeypatch.setattr(scan_start, "enqueue_pull_request", AsyncMock(return_value=("scan-new", True)))
    monkeypatch.setattr(scan_start, "is_same_commit", AsyncMock(return_value=False))  # asks the Git server
    # Risk scoring downloads the CISA KEV list.
    monkeypatch.setattr("services.contextual_risk.load_kev_catalog", AsyncMock(return_value=frozenset()))
    # A folder that exists: the Linux sandbox refuses to start in one that doesn't.
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    monkeypatch.setattr(autofix, "clone_repository", AsyncMock(return_value=str(checkout)))
    monkeypatch.setattr(autofix, "clone_token", AsyncMock(return_value=None))
    mem = MemDB()
    mem.tenants.docs.append({"_id": "default", "active": True})
    common = {"tenant_id": "default", "repo_id": "repo-1"}
    mem.repositories.docs.append(
        {
            "id": "repo-1",
            "tenant_id": "default",
            "name": "r",
            "url": "https://github.com/a/b",
            "target_url": "https://staging.example.com",
            "target_environment": "staging",  # a target without a label counts as production
            # Attack checks need proof that the operator controls the target.
            "target_verification": {"host": "staging.example.com", "verified_at": datetime.now(UTC).isoformat()},
            "created_at": "2026-12-01T00:00:00+00:00",
        }
    )
    mem.scans.docs.append(
        {**common, "id": "scan-1", "status": "completed", "started_at": "2026-12-01T00:00:00+00:00"}
    )
    mem.vulnerabilities.docs.append(
        {
            **common,
            "id": "vuln-1",
            "scan_id": "scan-1",
            "severity": "high",
            "title": "eval",
            "description": "d",
            "file_path": "a.py",
            "line_start": 1,
            "line_end": 1,
            "category": "bandit-B307",
            "owasp_category": "A03",
            "code_snippet": "",
            "detected_by": "Bandit",
            "created_at": "2026-12-01T00:00:00+00:00",
        }
    )
    llm = MagicMock()
    llm.generate_completion = AsyncMock(return_value=DIFF)
    llm.default_provider = AsyncMock(return_value="anthropic")
    monkeypatch.setattr(deps.state, "db", mem)
    monkeypatch.setattr(deps.state, "llm_orchestrator", llm)
    monkeypatch.setattr(deps.state, "git_integration_service", GitIntegrationService(TenantDatabase(mem)))
    monkeypatch.setattr(deps.state, "settings_manager", MagicMock())
    yield mem
    api_auth.configured_token_hashes.cache_clear()


@pytest.fixture
def mcp(db):
    """The MCP server wired to the real API app, recording every answer it gets."""
    import server as backend

    answers: list[httpx.Response] = []

    async def record(response: httpx.Response) -> None:
        answers.append(response)

    server, api = build_server(
        Settings(api_base="http://testserver", pat=TOKEN, request_timeout_s=30.0, log_level="INFO")
    )
    api._client = httpx.AsyncClient(  # noqa: SLF001 - the transport is the only thing swapped
        base_url="http://testserver",
        transport=httpx.ASGITransport(app=backend.app, raise_app_exceptions=False),
        headers={"Authorization": f"Bearer {TOKEN}"},
        event_hooks={"response": [record]},
    )
    return server, answers


async def _call(server, name: str, arguments: dict) -> str:
    request = CallToolRequest(params=CallToolRequestParams(name=name, arguments=arguments))
    result = await server.request_handlers[CallToolRequest](request)
    return result.root.content[0].text


async def _tools(server):
    return (await server.request_handlers[ListToolsRequest](ListToolsRequest())).root.tools


def _refused(answers) -> list[str]:
    return [
        f"{a.status_code} {a.request.method} {a.request.url.path}" for a in answers if a.status_code >= 400
    ]


@pytest.mark.asyncio
async def test_every_tool_is_accepted_by_the_api(mcp):
    server, answers = mcp
    problems = []
    for tool in await _tools(server):
        required = tool.inputSchema.get("required", [])
        arguments = {key: VALUES[key] for key in required}
        if tool.name == "fortknoxx.scan_diff":
            arguments["branch"] = VALUES["branch"]
        answers.clear()
        text = await _call(server, tool.name, arguments)
        if text.startswith(("❌", "Unknown tool")) or _refused(answers):
            problems.append((tool.name, _refused(answers), text[:200]))
    assert problems == []


@pytest.mark.asyncio
async def test_every_optional_argument_a_tool_offers_is_accepted(mcp):
    server, answers = mcp
    optional = {
        "branch": "feature",
        "commit_sha": "a" * 40,
        "changed_files": ["a.py"],
        "target_url": "https://staging.example.com",
        "openapi_url": "https://staging.example.com/openapi.json",
        "max_crawl_pages": 5,
        "templates": ["http/technologies/"],
        "environment": "staging",
        "provider": "openai",
        "model": "m",
        "repo_path": "/tmp/x",
        "severity": ["high"],
        "triage_status": ["open"],
        "limit": 5,
        "min_severity": "high",
        "adversarial_verdict": "verified",
    }
    problems = []
    for tool in await _tools(server):
        properties = tool.inputSchema.get("properties", {})
        arguments = {k: VALUES.get(k, optional.get(k)) for k in properties if k in VALUES or k in optional}
        answers.clear()
        await _call(server, tool.name, arguments)
        if _refused(answers):
            problems.append((tool.name, _refused(answers)))
    assert problems == []


@pytest.mark.asyncio
async def test_every_resource_is_served_by_the_api(mcp):
    server, answers = mcp
    listed = await server.request_handlers[ListResourcesRequest](ListResourcesRequest())
    templates = await server.request_handlers[ListResourceTemplatesRequest](ListResourceTemplatesRequest())
    uris = [str(r.uri) for r in listed.root.resources]
    filled = {"repo_id": "repo-1", "asset_id": "repo-1", "scan_id": "scan-1", "name": VALUES["name"]}
    uris += [t.uriTemplate.format(**filled) for t in templates.root.resourceTemplates]
    for uri in uris:
        await server.request_handlers[ReadResourceRequest](
            ReadResourceRequest(params=ReadResourceRequestParams(uri=uri))
        )
    assert _refused(answers) == []


@pytest.mark.asyncio
async def test_a_diff_scan_is_queued(mcp):
    server, answers = mcp
    text = await _call(server, "fortknoxx.scan_diff", {"repo_id": "repo-1", "branch": "feature"})
    assert "scan-new" in text and [a.status_code for a in answers] == [200]


@pytest.mark.asyncio
async def test_a_refusal_shows_the_reason_the_api_gave(mcp):
    server, _ = mcp
    text = await _call(server, "fortknoxx.scan_diff", {"repo_id": "repo-1"})
    assert "branch or commit_sha" in text


@pytest.mark.asyncio
async def test_suggest_fix_shows_what_was_checked(mcp):
    server, _ = mcp
    text = await _call(server, "fortknoxx.suggest_fix", {"vulnerability_id": "vuln-1"})
    assert "verified: no" in text and "not_checked" in text
