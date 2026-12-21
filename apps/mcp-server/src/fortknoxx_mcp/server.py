"""MCP server wiring — tools, resources, and stdio/HTTP transports."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import (
    GetPromptResult,
    ListPromptsResult,
    ListResourcesResult,
    ListToolsResult,
    Prompt,
    PromptArgument,
    PromptMessage,
    Resource,
    ResourceTemplate,
    TextContent,
    Tool,
)

from . import sie_tools, skills
from .api_client import ApiClient
from .config import Settings, load_settings

logger = logging.getLogger(__name__)


_SCAN_REPO_SCHEMA = {
    "type": "object",
    "properties": {
        "repo_id": {
            "type": "string",
            "description": "Registered FortKnoxx repository id.",
        },
    },
    "required": ["repo_id"],
    "additionalProperties": False,
}

_SCAN_DAST_SCHEMA = {
    "type": "object",
    "properties": {
        "repo_id": {
            "type": "string",
            "description": "Registered FortKnoxx repository id.",
        },
        "target_url": {
            "type": "string",
            "description": "Optional target URL (must match the registered repository host).",
        },
        "profile": {
            "type": "string",
            "enum": ["passive", "safe", "comprehensive"],
            "default": "safe",
        },
        "max_crawl_pages": {
            "type": "integer",
            "minimum": 1,
            "maximum": 1000,
            "default": 100,
        },
    },
    "required": ["repo_id"],
    "additionalProperties": False,
}

_GET_FINDINGS_SCHEMA = {
    "type": "object",
    "properties": {
        "scan_id": {"type": "string"},
        "min_severity": {
            "type": "string",
            "enum": ["critical", "high", "medium", "low"],
        },
        "adversarial_verdict": {
            "type": "string",
            "enum": ["verified", "disproved", "needs_validation"],
        },
    },
    "required": ["scan_id"],
    "additionalProperties": False,
}

_GET_FINDING_DETAIL_SCHEMA = {
    "type": "object",
    "properties": {"vulnerability_id": {"type": "string"}},
    "required": ["vulnerability_id"],
    "additionalProperties": False,
}

_SUGGEST_FIX_SCHEMA = {
    "type": "object",
    "properties": {
        "vulnerability_id": {"type": "string"},
        "repo_path": {"type": "string"},
        "provider": {
            "type": "string",
            "enum": ["openai", "anthropic", "gemini"],
            "default": "anthropic",
        },
        "model": {"type": "string"},
    },
    "required": ["vulnerability_id"],
    "additionalProperties": False,
}

_POLICY_CHECK_SCHEMA = {
    "type": "object",
    "properties": {"scan_id": {"type": "string"}},
    "required": ["scan_id"],
    "additionalProperties": False,
}

_COVERAGE_SCHEMA = {
    "type": "object",
    "properties": {"scan_id": {"type": "string"}},
    "required": ["scan_id"],
    "additionalProperties": False,
}

_REPO_STATS_SCHEMA = {
    "type": "object",
    "properties": {"repo_id": {"type": "string"}},
    "required": ["repo_id"],
    "additionalProperties": False,
}

_SCAN_DIFF_SCHEMA = {
    "type": "object",
    "properties": {
        "repo_id": {"type": "string"},
        "branch": {"type": "string"},
        "commit_sha": {"type": "string"},
        "changed_files": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["repo_id"],
    "additionalProperties": False,
}

_SCAN_API_SCHEMA = {
    "type": "object",
    "properties": {
        "repo_id": {"type": "string"},
        "openapi_url": {"type": "string"},
        "target_url": {"type": "string"},
    },
    "required": ["repo_id"],
    "additionalProperties": False,
}

_VERIFY_FINDING_SCHEMA = {
    "type": "object",
    "properties": {
        "scan_id": {"type": "string"},
        "finding_ids": {"type": "array", "items": {"type": "string"}},
        "environment": {"type": "string", "enum": ["development", "staging", "production"]},
        "authorization_id": {"type": "string"},
    },
    "required": ["scan_id", "finding_ids"],
    "additionalProperties": False,
}

_CANCEL_SCAN_SCHEMA = {
    "type": "object",
    "properties": {"scan_id": {"type": "string"}},
    "required": ["scan_id"],
    "additionalProperties": False,
}

_RUN_NUCLEI_SCHEMA = {
    "type": "object",
    "properties": {
        "repo_id": {"type": "string"},
        "target_url": {"type": "string"},
        "templates": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Allowlisted Nuclei template prefixes (e.g. http/technologies/).",
        },
    },
    "required": ["repo_id"],
    "additionalProperties": False,
}


def build_server(settings: Settings | None = None) -> tuple[Server, ApiClient]:
    """Construct the MCP server and the API client backing its tools."""
    settings = settings or load_settings()
    api = ApiClient(settings)
    server: Server = Server("fortknoxx-mcp")

    @server.list_tools()
    async def _list_tools() -> ListToolsResult:
        return ListToolsResult(
            tools=[
                Tool(
                    name="fortknoxx.scan_repo",
                    description="Trigger a full security scan against a FortKnoxx-registered repo.",
                    inputSchema=_SCAN_REPO_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.scan_dast",
                    description="Trigger an SSRF-guarded DAST scan against a registered target.",
                    inputSchema=_SCAN_DAST_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.get_findings",
                    description="List vulnerabilities for a scan (filterable by severity & verdict).",
                    inputSchema=_GET_FINDINGS_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.get_finding_detail",
                    description="Fetch full detail for a single vulnerability by id.",
                    inputSchema=_GET_FINDING_DETAIL_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.suggest_fix",
                    description="Generate a git-apply-validated unified diff (or advice) for a finding.",
                    inputSchema=_SUGGEST_FIX_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.policy_check",
                    description="Deterministic security gate check (fails closed on PARTIAL scans).",
                    inputSchema=_POLICY_CHECK_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.get_coverage_ledger",
                    description="Retrieve the machine-readable coverage ledger for a scan.",
                    inputSchema=_COVERAGE_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.repo_stats",
                    description="Headline metrics for a repository: score, severity & OWASP distributions.",
                    inputSchema=_REPO_STATS_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.scan_diff",
                    description="Trigger a fast diff scan on changed files/branch.",
                    inputSchema=_SCAN_DIFF_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.scan_api",
                    description="Trigger an SSRF-guarded OpenAPI/Schemathesis scan.",
                    inputSchema=_SCAN_API_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.get_attack_surface",
                    description="List registered URLs, OpenAPI specs, and exposure for a repo.",
                    inputSchema=_REPO_STATS_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.verify_finding",
                    description="Request non-destructive allowlisted verification for findings.",
                    inputSchema=_VERIFY_FINDING_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.cancel_scan",
                    description="Cancel an in-progress or queued scan.",
                    inputSchema=_CANCEL_SCAN_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.run_nuclei",
                    description="Scope-locked Nuclei recon with allowlisted templates.",
                    inputSchema=_RUN_NUCLEI_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.get_html_report",
                    description="Fetch the standalone interactive HTML report for a scan.",
                    inputSchema=_CANCEL_SCAN_SCHEMA,
                ),
                Tool(
                    name="fortknoxx.get_attack_chains",
                    description="Retrieve correlated multi-step attack chains for a scan.",
                    inputSchema=_CANCEL_SCAN_SCHEMA,
                ),
                *sie_tools.TOOLS,
                *skills.TOOLS,
            ]
        )

    @server.list_resources()
    async def _list_resources() -> ListResourcesResult:
        return ListResourcesResult(
            resources=[
                Resource(
                    uri="fortknoxx://policies/active",
                    name="Active security policies",
                    description="Currently-enforced FortKnoxx security gates for this tenant.",
                    mimeType="application/json",
                ),
                Resource(
                    uri="fortknoxx://standards/wstg",
                    name="OWASP WSTG v4.2 Checklist",
                    description="12-category OWASP Web Security Testing Guide reference.",
                    mimeType="application/json",
                ),
                *sie_tools.RESOURCES,
                *skills.list_resources(),
            ]
        )

    @server.list_resource_templates()
    async def _list_resource_templates() -> list[ResourceTemplate]:
        return [*sie_tools.RESOURCE_TEMPLATES, *skills.RESOURCE_TEMPLATES]

    @server.read_resource()
    async def _read_resource(uri: Any) -> str:
        uri_str = str(uri)
        skill_doc = skills.read_resource(uri_str)
        if skill_doc is not None:
            return skill_doc
        handled = await sie_tools.read_resource(api, uri_str)
        if handled is not None:
            return handled
        if uri_str == "fortknoxx://policies/active":
            return json.dumps(await api.get_active_policies(), indent=2)
        if uri_str == "fortknoxx://standards/wstg":
            return json.dumps(
                {
                    "standard": "OWASP WSTG v4.2",
                    "categories": [
                        "WSTG-INFO", "WSTG-CONF", "WSTG-IDNT", "WSTG-ATHN",
                        "WSTG-ATHZ", "WSTG-SESS", "WSTG-INPV", "WSTG-ERRH",
                        "WSTG-CRYP", "WSTG-BUSL", "WSTG-CLNT", "WSTG-APIT",
                    ],
                },
                indent=2,
            )
        if uri_str.startswith("fortknoxx://repos/") and uri_str.endswith("/latest-scan"):
            repo_id = uri_str.removeprefix("fortknoxx://repos/").removesuffix("/latest-scan")
            scans = await api.list_scans(repo_id)
            return json.dumps(scans[0] if scans else {}, indent=2, default=str)
        if uri_str.startswith("fortknoxx://scans/") and uri_str.endswith("/coverage"):
            scan_id = uri_str.removeprefix("fortknoxx://scans/").removesuffix("/coverage")
            return json.dumps(await api.get_scan_coverage(scan_id), indent=2, default=str)
        raise ValueError(f"Unknown resource URI: {uri_str}")

    @server.call_tool()
    async def _call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
        logger.info("tool: %s args=%s", name, arguments)

        try:
            if name == "fortknoxx.scan_repo":
                result = await api.trigger_scan(arguments["repo_id"])
                return _as_text(_format_scan_started(result))
            if name == "fortknoxx.scan_dast":
                result = await api.trigger_dast_scan(
                    arguments["repo_id"],
                    target_url=arguments.get("target_url"),
                    profile=arguments.get("profile", "safe"),
                    max_crawl_pages=arguments.get("max_crawl_pages", 100),
                )
                return _as_text(_format_scan_started(result))
            if name == "fortknoxx.get_findings":
                findings = await api.list_findings(arguments["scan_id"])
                min_sev = arguments.get("min_severity")
                if min_sev:
                    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
                    threshold = rank.get(min_sev, 0)
                    findings = [
                        f for f in findings if rank.get(str(f.get("severity")).lower(), 0) >= threshold
                    ]
                adv_filter = arguments.get("adversarial_verdict")
                if adv_filter:
                    findings = [
                        f
                        for f in findings
                        if (f.get("adversarial_triage") or {}).get("verdict") == adv_filter
                    ]
                return _as_text(_format_findings(findings))
            if name == "fortknoxx.get_finding_detail":
                finding = await api.get_finding(arguments["vulnerability_id"])
                return _as_text(json.dumps(finding, indent=2, default=str))
            if name == "fortknoxx.suggest_fix":
                return _as_text(await _handle_suggest_fix(api, arguments))
            if name == "fortknoxx.policy_check":
                return _as_text(await _handle_policy_check(api, arguments["scan_id"]))
            if name == "fortknoxx.get_coverage_ledger":
                ledger = await api.get_scan_coverage(arguments["scan_id"])
                return _as_text(json.dumps(ledger, indent=2, default=str))
            if name == "fortknoxx.repo_stats":
                stats = await api.get_repository_stats(arguments["repo_id"])
                return _as_text(_format_stats(stats))
            if name == "fortknoxx.scan_diff":
                res = await api.trigger_diff_scan(
                    arguments["repo_id"],
                    branch=arguments.get("branch"),
                    commit_sha=arguments.get("commit_sha"),
                    changed_files=arguments.get("changed_files"),
                )
                return _as_text(_format_scan_started(res))
            if name == "fortknoxx.scan_api":
                res = await api.trigger_api_scan(
                    arguments["repo_id"],
                    openapi_url=arguments.get("openapi_url"),
                    target_url=arguments.get("target_url"),
                )
                return _as_text(_format_scan_started(res))
            if name == "fortknoxx.get_attack_surface":
                surface = await api.get_attack_surface(arguments["repo_id"])
                return _as_text(json.dumps(surface, indent=2, default=str))
            if name == "fortknoxx.verify_finding":
                res = await api.verify_findings(
                    arguments["scan_id"],
                    arguments["finding_ids"],
                    environment=arguments.get("environment", "staging"),
                    authorization_id=arguments.get("authorization_id"),
                )
                return _as_text(json.dumps(res, indent=2, default=str))
            if name == "fortknoxx.cancel_scan":
                res = await api.cancel_scan(arguments["scan_id"])
                return _as_text(json.dumps(res, indent=2, default=str))
            if name == "fortknoxx.run_nuclei":
                res = await api.trigger_recon_scan(
                    arguments["repo_id"],
                    target_url=arguments.get("target_url"),
                    templates=arguments.get("templates"),
                )
                return _as_text(_format_scan_started(res))
            if name == "fortknoxx.get_html_report":
                html_doc = await api.get_html_report(arguments["scan_id"])
                return _as_text(html_doc)
            if name == "fortknoxx.get_attack_chains":
                chains = await api.get_attack_chains(arguments["scan_id"])
                return _as_text(json.dumps(chains, indent=2, default=str))
            skill_out = skills.call_tool(name, arguments)
            if skill_out is not None:
                return _as_text(skill_out)
            handled = await sie_tools.call_tool(api, name, arguments)
            if handled is not None:
                return _as_text(handled)
        except Exception as exc:  # noqa: BLE001 — surfaced to IDE.
            logger.exception("Tool %s failed", name)
            return _as_text(f"❌ {name} failed: {exc}")

        return _as_text(f"Unknown tool: {name}")

    @server.list_prompts()
    async def _list_prompts() -> ListPromptsResult:
        return ListPromptsResult(
            prompts=[
                Prompt(
                    name="pentest_staging_playbook",
                    description="Safe staging pentest workflow (recon -> DAST -> API -> verify -> HTML).",
                    arguments=[
                        PromptArgument(name="repo_id", description="Registered asset id", required=True),
                    ],
                ),
                Prompt(
                    name="security_review_repository",
                    description="Repository SAST/SCA/Secrets review with deterministic gate.",
                    arguments=[
                        PromptArgument(name="repo_id", description="Registered repository id", required=True),
                    ],
                ),
                Prompt(
                    name="wstg_assessment_playbook",
                    description="Systematic OWASP WSTG 12-category assessment workflow.",
                    arguments=[
                        PromptArgument(name="repo_id", description="Registered asset id", required=True),
                    ],
                ),
                *sie_tools.PROMPTS,
            ]
        )

    @server.get_prompt()
    async def _get_prompt(name: str, arguments: dict[str, str] | None = None) -> GetPromptResult:
        args = arguments or {}
        sie_prompt = sie_tools.get_prompt(name, args)
        if sie_prompt is not None:
            return sie_prompt
        repo_id = args.get("repo_id", "<repo_id>")
        if name == "wstg_assessment_playbook":
            text = (
                f"Assess `{repo_id}` systematically against `fortknoxx://standards/wstg`:\n"
                f"1. Read `fortknoxx://standards/wstg` and `fortknoxx.get_attack_surface`.\n"
                f"2. Run `fortknoxx.run_nuclei` (INFO/CONF) and `fortknoxx.scan_dast` (CLNT/ATHZ).\n"
                f"3. Run `fortknoxx.scan_api` (WSTG-APIT) and `fortknoxx.verify_finding` (WSTG-INPV).\n"
                f"4. Check `fortknoxx.get_coverage_ledger` for `wstg_coverage` % and export HTML."
            )
            return GetPromptResult(
                description="OWASP WSTG systematic assessment playbook",
                messages=[PromptMessage(role="user", content=TextContent(type="text", text=text))],
            )
        if name == "pentest_staging_playbook":
            text = (
                f"Execute a safe, scope-locked staging assessment for `{repo_id}`:\n"
                f"1. Call `fortknoxx.get_attack_surface` for `{repo_id}`.\n"
                f"2. Call `fortknoxx.run_nuclei` with allowlisted templates.\n"
                f"3. Call `fortknoxx.scan_dast` (safe) and `fortknoxx.scan_api`.\n"
                f"4. Call `fortknoxx.verify_finding` (non-destructive) on high/critical findings.\n"
                f"5. Call `fortknoxx.get_coverage_ledger`, `policy_check`, and `get_html_report`."
            )
            return GetPromptResult(
                description="Safe staging pentest playbook",
                messages=[PromptMessage(role="user", content=TextContent(type="text", text=text))],
            )
        if name == "security_review_repository":
            text = (
                f"Perform a repository security review for `{repo_id}`:\n"
                f"1. Call `fortknoxx.scan_repo` for `{repo_id}`.\n"
                f"2. Call `fortknoxx.get_findings` filtered by `min_severity=high`.\n"
                f"3. Call `fortknoxx.get_coverage_ledger` and `fortknoxx.policy_check`.\n"
                f"4. Call `fortknoxx.suggest_fix` for confirmed high/critical findings."
            )
            return GetPromptResult(
                description="Repository security review playbook",
                messages=[PromptMessage(role="user", content=TextContent(type="text", text=text))],
            )
        raise ValueError(f"Unknown prompt: {name}")

    return server, api


async def _handle_suggest_fix(api: ApiClient, arguments: dict[str, Any]) -> str:
    vuln_id = arguments["vulnerability_id"]
    provider = arguments.get("provider", "anthropic")
    model = arguments.get("model")
    try:
        autofix = await api.request_autofix(
            vulnerability_id=vuln_id,
            repo_path=arguments.get("repo_path"),
            provider=provider,
            model=model,
        )
        if autofix.get("diff"):
            return (
                f"applies_cleanly: {autofix.get('applies_cleanly')}\n"
                f"cached: {autofix.get('cached')}\n\n"
                f"```diff\n{autofix['diff']}\n```"
            )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code not in {400, 404, 503}:
            raise
    result = await api.request_ai_fix(
        vulnerability_id=vuln_id,
        provider=provider,
        model=model,
    )
    return result.get("recommendation") or json.dumps(result, indent=2)


async def _handle_policy_check(api: ApiClient, scan_id: str) -> str:
    """Relay the server's deterministic release gate verbatim.

    The verdict is computed server-side (scan state, triage, KEV, profile
    policy) so the agent, CI and the UI can never disagree about it.
    """
    gate = await api.get_release_gate(scan_id)
    keys = ("scan_id", "passed", "scan_status", "scan_completeness", "breach_count",
            "exempted_count", "reasons", "breaches")
    return json.dumps({k: gate.get(k) for k in keys}, indent=2, default=str)


def _as_text(value: str) -> list[TextContent]:
    return [TextContent(type="text", text=value)]


def _format_scan_started(result: dict[str, Any]) -> str:
    return (
        f"Scan started.\n"
        f"  scan_id: {result.get('scan_id')}\n"
        f"  status:  {result.get('status')}\n"
        f"  message: {result.get('message', result.get('target_url', ''))}"
    )


def _format_findings(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "No findings."
    lines = [f"{len(findings)} finding(s):", ""]
    for f in findings[:50]:
        adv = (f.get("adversarial_triage") or {}).get("verdict")
        adv_tag = f" [adv:{adv}]" if adv else ""
        lines.append(
            f"- [{str(f.get('severity', '?')).upper()}]{adv_tag} "
            f"{f.get('title', 'untitled')} "
            f"({f.get('owasp_category', 'A?')}) "
            f"@ {f.get('file_path', '?')}:{f.get('line_start', '?')}"
        )
    if len(findings) > 50:
        lines.append(f"... and {len(findings) - 50} more (truncated for readability)")
    return "\n".join(lines)


def _format_stats(stats: dict[str, Any]) -> str:
    if "message" in stats:
        return stats["message"]
    sev = stats.get("severity_distribution", {})
    return (
        f"Security score: {stats.get('security_score')}\n"
        f"Total vulnerabilities: {stats.get('total_vulnerabilities')}\n"
        f"  critical: {sev.get('critical', 0)}\n"
        f"  high:     {sev.get('high', 0)}\n"
        f"  medium:   {sev.get('medium', 0)}\n"
        f"  low:      {sev.get('low', 0)}\n"
        f"Files scanned: {stats.get('total_files_scanned')}"
    )


async def run_stdio() -> None:
    """Entry point for the stdio transport."""
    server, api = build_server()
    try:
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
    finally:
        await api.aclose()


def build_http_app(settings: Settings | None = None):
    """Build a Starlette ASGI app serving MCP over SSE/HTTP."""
    from mcp.server.sse import SseServerTransport
    from starlette.applications import Starlette
    from starlette.routing import Mount, Route

    server, api = build_server(settings)
    sse = SseServerTransport("/messages/")

    async def handle_sse(request):
        async with sse.connect_sse(request.scope, request.receive, request._send) as streams:
            await server.run(streams[0], streams[1], server.create_initialization_options())

    app = Starlette(
        routes=[
            Route("/sse", endpoint=handle_sse),
            Mount("/messages/", app=sse.handle_post_message),
        ],
        on_shutdown=[api.aclose],
    )
    return app


async def run_http(host: str = "127.0.0.1", port: int = 8080) -> None:
    """Entry point for the HTTP/SSE transport."""
    import uvicorn

    app = build_http_app()
    config = uvicorn.Config(app, host=host, port=port, log_level="info")
    uvicorn_server = uvicorn.Server(config)
    await uvicorn_server.serve()
