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

from engines.api_testing import login_gate
from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.data_exposure import DataExposureObserver
from engines.api_testing.http import add_observer
from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from engines.api_testing.ledger import attack_context
from engines.api_testing.proof import ProofResult
from engines.api_testing.verify_login import VerifyContext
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
    production_writes: bool = False,
) -> dict[str, Any]:
    """Returns ``{"findings": [...], "summary": {...}}`` or an empty result when it cannot run."""
    if not (primary_auth and secondary_auth):
        return _not_run("needs two identities")
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0}) or {}
    routes = await _routes_in_scope(db, repo_id, scan)
    if not routes:
        users = _users(http_client, primary_auth, secondary_auth, admin_auth)
        return await _nothing_to_test(users, VerifyContext(base_url, [], is_production))

    from services import expected_access, request_factory  # the engine needs storage only when a scan runs

    try:
        declared, guards = await expected_access.for_scan(db, repo_id, routes)
    except expected_access.BrokenPointer as exc:
        return _failed(str(exc))
    exposure = _ExposureAdapter()
    add_observer(http_client, exposure)
    cfg = AccessRunConfig(
        expected=declared,
        guards=guards,
        base_url=base_url,
        routes=routes,
        primary_auth=primary_auth,
        secondary_auth=secondary_auth,
        admin_auth=admin_auth,
        is_production=is_production,
        production_writes=production_writes,
    )
    building = await request_factory.attach(
        db, http_client, repo_id=repo_id, base_url=base_url, routes=routes
    )
    try:
        with attack_context("authz_read"):
            result = await run_access_tests(cfg, http_client)
    finally:
        building = building or await request_factory.finish(db, http_client, repo_id=repo_id, scan_id=scan_id)
    result["summary"]["request_building"] = building
    result["summary"]["expected_access"] = await expected_access.finish(db, repo_id, scan_id, result)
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
    summary = result["summary"]
    return {
        **{k: summary[k] for k in ("status", "reason", "warnings") if k in summary},
        "findings": findings,
        "summary": summary,
        "context_facts": result.get("context_facts", []),
    }


async def _nothing_to_test(sessions: dict[str, IdentitySession], context: VerifyContext) -> dict[str, Any]:
    """No routes to test, but how each login turned out is still reported."""
    await login_gate.verify_all(sessions, context)
    out = _not_run("no known routes")
    out["summary"].update(login_gate.report(sessions, []))
    return out


def _not_run(why: str) -> dict[str, Any]:
    reason = f"The access tests were not run: {why}."
    return {
        "status": "not_run",
        "reason": reason,
        "warnings": [reason],
        "findings": [],
        "summary": {"skipped": why},
    }


def _failed(why: str) -> dict[str, Any]:
    """The declaration could not be applied. Never run as if nothing were declared."""
    reason = f"The access tests failed: {why}."
    return {"status": "failed", "reason": reason, "error": reason, "warnings": [reason], "findings": [],
            "summary": {"status": "failed", "reason": reason}}  # fmt: skip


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


def _users(
    client: httpx.AsyncClient, primary: dict[str, Any], secondary: dict[str, Any] | None,
    admin: dict[str, Any] | None = None,
) -> dict[str, IdentitySession]:  # fmt: skip
    configs = {"primary": primary, "secondary": secondary, "admin": admin}
    return {name: IdentitySession(identity_from_auth_config(name, cfg), client)
            for name, cfg in configs.items() if cfg}  # fmt: skip


def _graphql_report(
    sessions: dict[str, IdentitySession], urls: list[str], results: list[ProofResult]
) -> dict[str, Any]:
    out = login_gate.report(sessions, [r.test for r in results])
    blocked = [s for s in sessions.values() if s.login_record.state != "verified"]
    out["skipped_tests"] += [
        {"test": f"GraphQL access tests of {s.display_name} on {url}",
         "reason": s.login_record.skip_reason(s.display_name)}
        for s in blocked for url in urls]  # fmt: skip
    return out


def graphql_run_fields(report: dict[str, Any]) -> dict[str, Any]:
    """The scanner run's ending when the access tests behind it did not all run."""
    if "status" not in report:
        return {}
    # "partial" even when none ran: the unauthenticated GraphQL checks of the same run did.
    reason = report["reason"]
    return {"status": "partial", "reason": reason, "error": reason, "warnings": report["warnings"]}


async def run_graphql_suite(
    db: Any,
    repo_id: str,
    urls: list[str],
    http_client: httpx.AsyncClient,
    primary_auth: dict[str, Any],
    secondary_auth: dict[str, Any] | None,
    *,
    report: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """The FK-GQL proof tests against every GraphQL endpoint found. The burst test is left out on production.

    Only verified users are used. ``report`` receives their login states, the skipped tests and,
    when something did not run, ``status`` / ``reason`` / ``warnings``.
    """
    from engines.api_testing.checks.graphql_tests import run_graphql_tests

    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0}) or {}
    is_production = str(repo.get("target_environment") or "").lower() == "production"
    sessions = _users(http_client, primary_auth, secondary_auth)
    origin = str(httpx.URL(urls[0]).copy_with(path="/", query=None))
    routes = await known_routes(db, repo_id)
    context = VerifyContext(origin, routes, is_production, graphql_urls=tuple(urls))
    await login_gate.verify_all(sessions, context)
    signed_in = login_gate.usable(sessions)
    anon = IdentitySession(Identity("anonymous", role="anonymous"), http_client)
    results: list[ProofResult] = []
    for url in urls if "primary" in signed_in else []:
        results += await run_graphql_tests(
            url, a=signed_in["primary"], b=signed_in.get("secondary"), anon=anon, is_production=is_production
        )
    if report is not None:
        report.update(_graphql_report(sessions, urls, results))
    return [finding for result in results if (finding := result.to_finding())]
