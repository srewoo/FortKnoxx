"""Glue the Phase 3/4 access engine into a DAST scan (tasks 3.1–3.6, 4.1).

One entry point the orchestrator calls when two identities are configured.
It loads the repo's known routes, runs the access grid (``access_runner``),
attaches the passive data-exposure observer, and joins confirmed
access-control findings with the intended-policy extraction (B2). Kept out
of ``dast_orchestrator.py``, which is over the size limit.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.data_exposure import DataExposureObserver
from engines.api_testing.http import add_observer
from engines.api_testing.ledger import attack_context
from services.access_matrix import build_cells, store_matrix
from services.api_catalog import known_routes

logger = logging.getLogger(__name__)


class _ExposureAdapter:
    """Bridge the guarded transport's observer protocol to DataExposureObserver."""

    def __init__(self) -> None:
        self.inner = DataExposureObserver()

    def observe(self, request: httpx.Request, response: httpx.Response, tags: dict[str, str]) -> None:
        self.inner.observe(request.method, str(request.url), dict(request.headers), response.status_code,
                           dict(response.headers), response.content, tags.get("identity", "unknown"))

    def findings(self) -> list[dict[str, Any]]:
        return self.inner.findings()


async def _routes_in_scope(db: Any, repo_id: str, scan: dict[str, Any]) -> list[tuple[str, str]]:
    """All known routes, or for a PR scan only those defined in the changed files."""
    changed = set(scan.get("changed_files") or ())
    if not changed:
        return await known_routes(db, repo_id)
    docs = await db.api_code_routes.find({"repo_id": repo_id}, {"_id": 0}).to_list(10_000)
    return [(d["method"], d["template"]) for d in docs if d.get("file") in changed]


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
    cfg = AccessRunConfig(base_url=base_url, routes=routes, primary_auth=primary_auth,
                          secondary_auth=secondary_auth, admin_auth=admin_auth, is_production=is_production)
    with attack_context("authz_read"):
        result = await run_access_tests(cfg, http_client)
    await store_matrix(
        db, repo_id=repo_id, scan_id=scan_id, cells=build_cells(result["observations"]),
        commit_sha=scan.get("commit_sha"), partial=bool(scan.get("changed_files")),
    )

    findings = result["findings"] + exposure.findings()
    findings += _policy_findings(repo_path, findings)
    return {"findings": findings, "summary": result["summary"], "context_facts": result.get("context_facts", [])}


def _policy_findings(repo_path: str | None, live_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Intended-policy join (task 4.1). Best-effort; never fails the scan."""
    if not repo_path:
        return []
    try:
        from engines.api_testing.policy import policy_findings

        confirmed = [f for f in live_findings if f.get("proof_outcome") == "confirmed"
                     and f.get("test_id", "").startswith(("FK-BL", "FK-MA"))]
        return policy_findings(repo_path, live_findings=confirmed or None)
    except Exception as exc:  # noqa: BLE001
        logger.warning("intended-policy extraction skipped: %s", exc)
        return []
