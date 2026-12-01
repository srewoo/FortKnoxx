"""Attack-chain correlator (inspired by BitterSecurity/Decepticon's attack graph).

Links isolated static/secret/DAST findings into compound attack paths so
chaining risks (e.g., leaked key + exposed service, or CORS reflection +
admin endpoint) are surfaced at critical priority.
"""

from __future__ import annotations

from typing import Any


def _classify_node(finding: dict[str, Any]) -> set[str]:
    text = " ".join(
        str(finding.get(k, "")).lower()
        for k in ("category", "title", "cwe", "detected_by", "description")
    )
    tags: set[str] = set()
    if any(k in text for k in ("gitleaks", "trufflehog", "secret", "key", "password", "token", "cwe-798", "cwe-259")):
        tags.add("credential_leak")
    if any(k in text for k in ("cors", "cswsh", "samesite", "cwe-942", "cwe-346")):
        tags.add("session_hijack")
    if any(k in text for k in ("unauthenticated", "cwe-306", "cross-tenant", "idor", "cwe-639", "graphql-introspection")):
        tags.add("exposed_surface")
    if any(k in text for k in ("pickle", "deserial", "cwe-502", "rce", "command", "cwe-78", "sql-injection", "cwe-89")):
        tags.add("code_exec_or_data")
    return tags


def correlate_attack_chains(
    findings: list[dict[str, Any]],
    *,
    discovered_endpoints: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Correlate individual findings into multi-step attack chains."""
    buckets: dict[str, list[dict[str, Any]]] = {
        "credential_leak": [],
        "session_hijack": [],
        "exposed_surface": [],
        "code_exec_or_data": [],
    }
    for f in findings:
        for tag in _classify_node(f):
            buckets[tag].append(f)

    chains: list[dict[str, Any]] = []
    endpoints = discovered_endpoints or {}
    has_live_surface = bool(
        buckets["exposed_surface"]
        or endpoints.get("graphql_urls")
        or endpoints.get("openapi_urls")
    )

    if buckets["credential_leak"] and (has_live_surface or buckets["code_exec_or_data"]):
        chains.append(
            {
                "chain_id": "chain-cred-to-access",
                "title": "Leaked Credential + Exposed Attack Surface",
                "chain_risk": "critical",
                "steps": [
                    f"Credential exposure ({len(buckets['credential_leak'])} finding(s))",
                    "Reachable API/GraphQL or code-execution surface",
                    "Potential full tenant/service takeover",
                ],
                "finding_ids": [f.get("id") for f in buckets["credential_leak"][:5] if f.get("id")],
            }
        )

    if buckets["session_hijack"] and (buckets["exposed_surface"] or buckets["code_exec_or_data"]):
        chains.append(
            {
                "chain_id": "chain-cors-session-takeover",
                "title": "Credentialed CORS/Origin Bypass + Sensitive Endpoint",
                "chain_risk": "critical",
                "steps": [
                    f"Origin/CORS session hijack ({len(buckets['session_hijack'])} finding(s))",
                    "Authenticated admin/tenant API surface",
                    "Cross-origin secret or SSO/integration takeover",
                ],
                "finding_ids": [f.get("id") for f in buckets["session_hijack"][:5] if f.get("id")],
            }
        )

    if buckets["exposed_surface"] and buckets["code_exec_or_data"]:
        chains.append(
            {
                "chain_id": "chain-unauth-to-exec",
                "title": "Unauthenticated/Exposed Surface + Injection/Deserialization",
                "chain_risk": "critical",
                "steps": [
                    f"Exposed/unauthenticated surface ({len(buckets['exposed_surface'])} finding(s))",
                    f"Injection/deserialization sink ({len(buckets['code_exec_or_data'])} finding(s))",
                    "Pre-auth RCE or cross-tenant data exfiltration",
                ],
                "finding_ids": [
                    f.get("id")
                    for f in (buckets["exposed_surface"][:3] + buckets["code_exec_or_data"][:3])
                    if f.get("id")
                ],
            }
        )

    return chains


async def correlate_repo_attack_graph(db: Any, repo_id: str) -> dict[str, Any]:
    """Build a cross-scan attack graph linking static repo findings and live DAST findings."""
    findings = await db.vulnerabilities.find({"repo_id": repo_id}, {"_id": 0}).to_list(10000)
    scans = await db.scans.find({"repo_id": repo_id}, {"_id": 0}).to_list(100)

    merged_endpoints: dict[str, Any] = {"graphql_urls": [], "openapi_urls": []}
    for s in scans:
        disc = s.get("discovered_endpoints") or {}
        for u in disc.get("graphql_urls") or []:
            if u not in merged_endpoints["graphql_urls"]:
                merged_endpoints["graphql_urls"].append(u)
        for u in disc.get("openapi_urls") or []:
            if u not in merged_endpoints["openapi_urls"]:
                merged_endpoints["openapi_urls"].append(u)

    chains = correlate_attack_chains(findings, discovered_endpoints=merged_endpoints)

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for idx, f in enumerate(findings[:50]):
        node_id = str(f.get("id") or f"node-{idx}")
        tags = sorted(_classify_node(f))
        nodes.append(
            {
                "id": node_id,
                "label": f.get("title", "finding"),
                "source": f.get("detected_by", "unknown"),
                "tags": tags,
            }
        )
    for c in chains:
        fids = c.get("finding_ids") or []
        for a, b in zip(fids, fids[1:], strict=False):
            edges.append({"from": a, "to": b, "chain_id": c["chain_id"], "risk": c["chain_risk"]})

    return {
        "repo_id": repo_id,
        "total_findings": len(findings),
        "discovered_endpoints": merged_endpoints,
        "nodes": nodes,
        "edges": edges,
        "chains": chains,
    }
