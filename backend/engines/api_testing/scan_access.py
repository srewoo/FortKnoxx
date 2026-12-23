"""Glue the Phase 3/4 access engine into a DAST scan (tasks 3.1–3.6, 4.1).

One entry point the orchestrator calls when two identities are configured.
It loads the repo's known routes, runs the access grid (``access_runner``),
attaches the passive data-exposure observer, and joins confirmed
access-control findings with the intended-policy extraction (B2). Kept out
of ``dast_orchestrator.py``, which is over the size limit.
"""

from __future__ import annotations

import logging
import re
from typing import Any

import httpx

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.data_exposure import DataExposureObserver
from engines.api_testing.http import add_observer
from engines.api_testing.ledger import attack_context
from services.access_matrix import build_cells, store_matrix
from services.api_catalog import known_routes, normalise

logger = logging.getLogger(__name__)


def _once_per_field(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One finding per field of an endpoint, however many test users received it."""
    kept: dict[tuple[str, ...], dict[str, Any]] = {}
    for finding in findings:
        seen = finding["evidence"]
        place = re.sub(r"\[\d+\]", "[]", str(seen["location"]))
        first = kept.setdefault((finding["rule_id"], seen["endpoint"], place), {**finding, "seen_as": []})
        if seen["identity"] not in first["seen_as"]:
            first["seen_as"].append(seen["identity"])
    for finding in kept.values():
        if len(finding["seen_as"]) > 1:
            finding["description"] += f" Received as: {', '.join(finding['seen_as'])}."
    return list(kept.values())


class _ExposureAdapter:
    """Bridge the guarded transport's observer protocol to DataExposureObserver."""

    def __init__(self) -> None:
        self.inner = DataExposureObserver()

    def observe(self, request: httpx.Request, response: httpx.Response, tags: dict[str, str]) -> None:
        self.inner.observe(
            request.method,
            str(request.url),
            dict(request.headers),
            response.status_code,
            dict(response.headers),
            response.content,
            tags.get("identity", "unknown"),
        )

    def findings(self) -> list[dict[str, Any]]:
        return _once_per_field(self.inner.findings())


async def _routes_in_scope(db: Any, repo_id: str, scan: dict[str, Any]) -> list[tuple[str, str]]:
    """All known routes, or for a PR scan only those defined in the changed files."""
    changed = set(scan.get("changed_files") or ())
    if not changed:
        return _distinct(await known_routes(db, repo_id))
    docs = await db.api_code_routes.find({"repo_id": repo_id}, {"_id": 0}).to_list(10_000)
    return _distinct([(d["method"], d["template"]) for d in docs if d.get("file") in changed])


def _distinct(routes: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """One route per method and path. The code may say ``{carId}`` where the spec says ``{vehicleId}``:
    testing both doubles the requests and reports every flaw twice. The first source (the code) names it."""
    kept: dict[tuple[str, str], tuple[str, str]] = {}
    for method, template in routes:
        kept.setdefault((method, normalise(template)), (method, template))
    return list(kept.values())


async def run_access_suite(
    db: Any,
    *,
    repo_id: str,
    repo_path: str | None,
    scan_id: str,
    base_url: str,
    http_client: httpx.AsyncClient,
    primary_auth: dict[str, Any] | None,
    secondary_auth: dict[str, Any] | None,
    admin_auth: dict[str, Any] | None = None,
    is_production: bool = False,
) -> dict[str, Any]:
    """Returns ``{"findings": [...], "summary": {...}}`` or an empty result when it cannot run."""
    if not (primary_auth and secondary_auth):
        return {"findings": [], "summary": {"skipped": "needs two identities"}}
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0}) or {}
    routes = await _routes_in_scope(db, repo_id, scan)
    if not routes:
        return {"findings": [], "summary": {"skipped": "no known routes"}}

    exposure = _ExposureAdapter()
    add_observer(http_client, exposure)
    cfg = AccessRunConfig(
        base_url=base_url,
        routes=routes,
        primary_auth=primary_auth,
        secondary_auth=secondary_auth,
        admin_auth=admin_auth,
        is_production=is_production,
    )
    with attack_context("authz_read"):
        result = await run_access_tests(cfg, http_client)
    await store_matrix(
        db,
        repo_id=repo_id,
        scan_id=scan_id,
        cells=build_cells(result["observations"]),
        commit_sha=scan.get("commit_sha"),
        partial=bool(scan.get("changed_files")),
    )

    findings = result["findings"] + _not_already_proven(exposure.findings(), result["findings"])
    findings += _policy_findings(repo_path, findings)
    return {
        "findings": findings,
        "summary": result["summary"],
        "context_facts": result.get("context_facts", []),
    }


# Proofs that someone read an object they shouldn't: a secret in it is the same finding.
_READ_PROOFS = frozenset({"FK-BL001", "FK-BL002", "FK-BL003", "FK-BL011", "FK-BL014"})


def _not_already_proven(exposed: list[dict[str, Any]], proven: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A secret that one user reads from another's object is one finding, not one per object read."""
    routes = [
        re.compile(re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(str(f["file_path"]))) + "/?$")
        for f in proven
        if f.get("proof_outcome") == "confirmed" and f.get("test_id") in _READ_PROOFS
    ]
    return [f for f in exposed if not any(r.match(str(f.get("file_path"))) for r in routes)]


def _policy_findings(repo_path: str | None, live_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Intended-policy join (task 4.1). Best-effort; never fails the scan."""
    if not repo_path:
        return []
    try:
        from engines.api_testing.policy import policy_findings

        confirmed = [
            f
            for f in live_findings
            if f.get("proof_outcome") == "confirmed" and f.get("test_id", "").startswith(("FK-BL", "FK-MA"))
        ]
        return policy_findings(repo_path, live_findings=confirmed or None)
    except Exception as exc:  # noqa: BLE001
        logger.warning("intended-policy extraction skipped: %s", exc)
        return []


async def run_graphql_suite(
    db: Any,
    repo_id: str,
    urls: list[str],
    http_client: httpx.AsyncClient,
    primary_auth: dict[str, Any],
    secondary_auth: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """The FK-GQL proof tests against every GraphQL endpoint found. The burst test is left out on production."""
    from engines.api_testing.checks.graphql_tests import run_graphql_tests
    from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config

    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0}) or {}
    is_production = str(repo.get("target_environment") or "").lower() == "production"
    a = IdentitySession(identity_from_auth_config("primary", primary_auth), http_client)
    b = (
        IdentitySession(identity_from_auth_config("secondary", secondary_auth), http_client)
        if secondary_auth
        else None
    )
    anon = IdentitySession(Identity("anonymous", role="anonymous"), http_client)
    results = []
    for url in urls:
        results += await run_graphql_tests(url, a=a, b=b, anon=anon, is_production=is_production)
    return [finding for result in results if (finding := result.to_finding())]
