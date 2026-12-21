"""SIE spec §8.2/§8.6/§8.7 tools, resources and prompts not covered by server.py.

Kept in its own module so server.py stays a wiring file. Nothing here can
change a finding's triage status: agents explain and prioritise, people
decide (ADR-005 "AI is advisory").
"""

from __future__ import annotations

import json
from typing import Any

from mcp.types import (
    GetPromptResult,
    Prompt,
    PromptArgument,
    PromptMessage,
    Resource,
    ResourceTemplate,
    TextContent,
    Tool,
)

from .api_client import ApiClient

_PROFILE = {"type": "string", "enum": ["quick", "standard", "comprehensive"], "default": "standard"}
_REPO = {"repo_id": {"type": "string", "description": "Registered FortKnoxx repository id (see fortknoxx://assets)."}}
_SEVERITIES = ["critical", "high", "medium", "low", "info"]
_TRIAGE = [
    "new",
    "open",
    "needs_triage",
    "confirmed",
    "remediation",
    "resolved",
    "false_positive",
    "accepted_risk",
    "expiry_review",
]

# Category tools: (tool suffix, backend category, description)
_CATEGORY_TOOLS = (
    ("scan_secrets", "secrets", "Scan current files and git history for secrets (Gitleaks + TruffleHog)."),
    ("scan_dependencies", "dependencies", "Check dependency vulnerabilities (Trivy, Grype, OSV, audits)."),
    ("scan_iac", "iac", "Scan infrastructure-as-code (Checkov, KICS, Kubescape, Hadolint)."),
    ("scan_container", "container", "Scan Dockerfiles and container dependencies in the repository."),
)


def _schema(props: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


_SCAN_ID = _schema({"scan_id": {"type": "string"}}, ["scan_id"])

TOOLS: list[Tool] = [
    Tool(
        name="fortknoxx.scan_repository",
        description="Start a repository scan with a named profile (quick | standard | comprehensive).",
        inputSchema=_schema({**_REPO, "profile": _PROFILE}, ["repo_id", "profile"]),
    ),
    *(
        Tool(name=f"fortknoxx.{suffix}", description=desc, inputSchema=_schema(dict(_REPO), ["repo_id"]))
        for suffix, _, desc in _CATEGORY_TOOLS
    ),
    Tool(
        name="fortknoxx.get_scan_status",
        description="Scan state (queued/running/completed/partial/failed/...) with per-scanner reasons.",
        inputSchema=_SCAN_ID,
    ),
    Tool(
        name="fortknoxx.search_findings",
        description="Search findings for a repository by severity and triage status.",
        inputSchema=_schema(
            {
                **_REPO,
                "severity": {"type": "array", "items": {"type": "string", "enum": _SEVERITIES}},
                "triage_status": {"type": "array", "items": {"type": "string", "enum": _TRIAGE}},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50},
            },
            ["repo_id"],
        ),
    ),
    Tool(
        name="fortknoxx.explain_finding",
        description="Explain a finding's impact, evidence, location and recommended remediation.",
        inputSchema=_schema({"vulnerability_id": {"type": "string"}}, ["vulnerability_id"]),
    ),
    Tool(
        name="fortknoxx.prioritize_findings",
        description="Rank a scan's findings by contextual risk (severity, EPSS/KEV, exposure, data, criticality).",
        inputSchema=_schema(
            {"scan_id": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 10}},
            ["scan_id"],
        ),
    ),
    Tool(
        name="fortknoxx.generate_security_report",
        description="Consolidated markdown report: gate verdict, coverage, and top risks for a scan.",
        inputSchema=_SCAN_ID,
    ),
]
TOOL_NAMES = frozenset(t.name for t in TOOLS)

RESOURCES: list[Resource] = [
    Resource(
        uri="fortknoxx://assets",
        name="Registered assets",
        description="Repositories and applications FortKnoxx may scan.",
        mimeType="application/json",
    ),
    Resource(
        uri="fortknoxx://policies",
        name="Scan profiles",
        description="Version-controlled scan profiles and their release-gate policies.",
        mimeType="application/json",
    ),
]
RESOURCE_TEMPLATES: list[ResourceTemplate] = [
    ResourceTemplate(
        uriTemplate="fortknoxx://assets/{asset_id}/metadata", name="Asset metadata", mimeType="application/json"
    ),
    ResourceTemplate(
        uriTemplate="fortknoxx://scans/{scan_id}/summary", name="Scan summary", mimeType="application/json"
    ),
    ResourceTemplate(
        uriTemplate="fortknoxx://scans/{scan_id}/findings", name="Scan findings", mimeType="application/json"
    ),
]


def _dump(value: Any) -> str:
    return json.dumps(value, indent=2, default=str)


def _scan_summary(scan: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "id",
        "repo_id",
        "status",
        "status_reasons",
        "profile",
        "tier",
        "categories",
        "started_at",
        "completed_at",
        "vulnerabilities_count",
        "critical_count",
        "high_count",
        "medium_count",
        "low_count",
    )
    return {k: scan.get(k) for k in keys if k in scan}


def explain(finding: dict[str, Any]) -> str:
    """Deterministic explanation built from stored fields — no model call."""
    loc = finding.get("url") or f"{finding.get('file_path', '?')}:{finding.get('line_start', '?')}"
    lines = [
        f"## {finding.get('title', 'Untitled finding')}",
        f"- Severity: {str(finding.get('severity', '?')).upper()}"
        + (f" (risk score {finding['risk_score']}/100)" if finding.get("risk_score") is not None else ""),
        f"- Weakness: {finding.get('cwe') or 'n/a'} · OWASP {finding.get('owasp_category') or 'n/a'}",
        f"- Location: {loc}"
        + (f" [{finding.get('method')} param={finding.get('param')}]" if finding.get("method") else ""),
        f"- Detected by: {finding.get('detected_by', '?')} · triage: {finding.get('triage_status') or 'open'}",
    ]
    if finding.get("kev"):
        lines.append("- **Listed in CISA Known Exploited Vulnerabilities — fix first.**")
    if finding.get("cve_id"):
        lines.append(f"- CVE: {finding['cve_id']} (CVSS {finding.get('cvss_score') or 'n/a'})")
    lines += ["", "### What it means", str(finding.get("description") or "No description recorded.")[:2000]]
    if finding.get("evidence") or finding.get("code_snippet"):
        lines += ["", "### Evidence", "```", str(finding.get("evidence") or finding.get("code_snippet"))[:1500], "```"]
    lines += [
        "",
        "### Recommended remediation",
        str(finding.get("fix_recommendation") or "Use fortknoxx.suggest_fix for a validated patch.")[:2000],
    ]
    return "\n".join(lines)


async def _report(api: ApiClient, scan_id: str) -> str:
    gate = await api.get_release_gate(scan_id)
    coverage = await api.get_scan_coverage(scan_id)
    ranked = await api.prioritize_findings(scan_id, limit=10)
    out = [
        f"# Security report — scan {scan_id}",
        f"**Gate: {'PASS' if gate.get('passed') else 'FAIL'}** · scan status `{gate.get('scan_status')}` · "
        f"{gate.get('breach_count', 0)} breaching, {gate.get('exempted_count', 0)} triaged out",
        *(f"- {r}" for r in gate.get("reasons", [])),
        "",
        "## Coverage",
        f"Executed: {', '.join(s['name'] for s in coverage.get('scanners_executed', [])) or 'none'}",
        f"Missing/failed: {', '.join(s['name'] for s in coverage.get('scanners_failed_or_skipped', [])) or 'none'}",
        "",
        "## Top risks",
    ]
    for f in ranked.get("data", []):
        kev = " · KEV" if f.get("kev") else ""
        out.append(
            f"- [{f.get('risk_score')}] {str(f.get('severity', '?')).upper()}{kev} — {f.get('title')} "
            f"(`{f.get('id')}`)"
        )
    return "\n".join(out)


async def call_tool(api: ApiClient, name: str, args: dict[str, Any]) -> str | None:
    """Handle an SIE tool; returns None when ``name`` is not one of ours."""
    if name not in TOOL_NAMES:
        return None
    if name == "fortknoxx.scan_repository":
        return _dump(await api.trigger_scan(args["repo_id"], profile=args.get("profile", "standard")))
    for suffix, category, _ in _CATEGORY_TOOLS:
        if name == f"fortknoxx.{suffix}":
            return _dump(await api.trigger_scan(args["repo_id"], categories=[category]))
    if name == "fortknoxx.get_scan_status":
        return _dump(_scan_summary(await api.get_scan(args["scan_id"])))
    if name == "fortknoxx.search_findings":
        res = await api.search_findings(
            repo_id=args["repo_id"],
            severity=args.get("severity"),
            triage_status=args.get("triage_status"),
            limit=args.get("limit", 50),
        )
        return _dump(res)
    if name == "fortknoxx.explain_finding":
        return explain(await api.get_finding(args["vulnerability_id"]))
    if name == "fortknoxx.prioritize_findings":
        return _dump(await api.prioritize_findings(args["scan_id"], limit=args.get("limit", 10)))
    return await _report(api, args["scan_id"])  # generate_security_report


async def read_resource(api: ApiClient, uri: str) -> str | None:
    if uri == "fortknoxx://assets":
        return _dump(await api.list_assets())
    if uri == "fortknoxx://policies":
        return _dump(await api.list_scan_profiles())
    if uri.startswith("fortknoxx://assets/") and uri.endswith("/metadata"):
        asset_id = uri.removeprefix("fortknoxx://assets/").removesuffix("/metadata")
        return _dump({**await api.get_asset(asset_id), "history": (await api.get_asset_history(asset_id))["data"]})
    if uri.startswith("fortknoxx://scans/") and uri.endswith("/summary"):
        return _dump(_scan_summary(await api.get_scan(uri.removeprefix("fortknoxx://scans/").removesuffix("/summary"))))
    if uri.startswith("fortknoxx://scans/") and uri.endswith("/findings"):
        return _dump(await api.list_findings(uri.removeprefix("fortknoxx://scans/").removesuffix("/findings")))
    return None


_PROMPTS: dict[str, tuple[str, str, str]] = {
    # name: (argument, description, template)
    "security_review_merge_request": (
        "repo_id",
        "Review a merge request's changes with a fast diff scan and the release gate.",
        "Review the merge request for `{arg}`:\n1. `fortknoxx.scan_diff` with the MR branch and changed files.\n"
        "2. Poll `fortknoxx.get_scan_status` until terminal; a PARTIAL scan cannot pass.\n"
        "3. `fortknoxx.policy_check`, then `fortknoxx.explain_finding` for each breach.\n"
        "4. Offer `fortknoxx.suggest_fix` diffs. Do not claim a finding is a false positive — "
        "recommend it for human triage instead.",
    ),
    "investigate_vulnerability": (
        "vulnerability_id",
        "Investigate one finding: impact, evidence, exploitability, fix.",
        "Investigate finding `{arg}`:\n1. `fortknoxx.explain_finding`.\n2. Check KEV/EPSS via "
        "`fortknoxx.prioritize_findings` for its scan.\n3. If a registered staging target exists, request "
        "`fortknoxx.verify_finding` (non-destructive).\n4. Propose `fortknoxx.suggest_fix`. Report confidence "
        "honestly; verification, not your opinion, confirms a finding.",
    ),
    "review_dependency_risk": (
        "repo_id",
        "Dependency risk review ordered by known exploitation.",
        "Review dependency risk for `{arg}`:\n1. `fortknoxx.scan_dependencies`, poll `get_scan_status`.\n"
        "2. `fortknoxx.prioritize_findings`; list KEV entries first, then EPSS-high.\n"
        "3. For each, give the fixed version and upgrade blast radius.",
    ),
    "generate_security_regression_tests": (
        "vulnerability_id",
        "Write regression tests that fail while a finding is present.",
        "For finding `{arg}`: call `fortknoxx.explain_finding`, then write a focused unit or integration "
        "test in the repository's own framework that fails on the vulnerable code and passes once fixed. "
        "Use benign payloads only.",
    ),
}

PROMPTS: list[Prompt] = [
    Prompt(
        name=name,
        description=desc,
        arguments=[PromptArgument(name=arg, description=arg.replace("_", " "), required=True)],
    )
    for name, (arg, desc, _) in _PROMPTS.items()
]


def get_prompt(name: str, arguments: dict[str, str]) -> GetPromptResult | None:
    if name not in _PROMPTS:
        return None
    arg, desc, template = _PROMPTS[name]
    text = template.format(arg=arguments.get(arg, f"<{arg}>"))
    return GetPromptResult(
        description=desc, messages=[PromptMessage(role="user", content=TextContent(type="text", text=text))]
    )
