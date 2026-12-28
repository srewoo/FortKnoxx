"""Mounts every route module on the authenticated or the public router.

Every /api route requires authentication unless it is mounted on the public
router (liveness probe, session login, runner endpoints that carry their own
per-runner tokens). Default deny: a module added to ``AUTHENTICATED`` is
protected without anyone having to remember to protect it.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from api.routes import (
    access_matrix,
    access_policy,
    ai_fix,
    api_keys,
    approvals,
    assets,
    auth_session,
    autofix,
    catalog,
    custom_llm,
    dismissals,
    exports,
    findings,
    git_hooks,
    health,
    identities,
    images,
    ingest,
    integrations,
    live_scans,
    meta,
    notifications,
    pentest,
    policies,
    reports,
    repositories,
    retest,
    risk,
    runner_jobs,
    runners,
    scan_start,
    scans,
    settings,
    stats,
    target_verification,
    tenants,
    test_reports,
    tickets,
    tokens,
    trends,
    triage,
    webhooks,
)
from auth.authorize import authorize

# Order is significant where paths overlap: scan_start's POST /scans/{repo_id}
# is registered before the scans module, as it always was.
AUTHENTICATED = (
    auth_session,
    repositories,
    scan_start,
    pentest,
    scans,
    live_scans,
    target_verification,
    policies,
    approvals,
    identities,
    catalog,
    ingest,
    retest,
    triage,
    dismissals,
    risk,
    runner_jobs,
    assets,
    findings,
    ai_fix,
    meta,
    stats,
    settings,
    api_keys,
    custom_llm,
    reports,
    autofix,
    trends,
    webhooks,
    integrations,
    tokens,
    tenants,
    access_matrix,
    access_policy,
    test_reports,
    images,
    git_hooks,
    exports,
    notifications,
    tickets,
)


def build_routers() -> tuple[APIRouter, APIRouter]:
    """Return ``(public_router, api_router)``, both prefixed with /api."""
    api_router = APIRouter(prefix="/api", dependencies=[Depends(authorize)])
    public_router = APIRouter(prefix="/api")
    public_router.include_router(health.router)
    public_router.include_router(auth_session.public_router)
    # Webhooks from GitHub and GitLab carry a secret per repository.
    public_router.include_router(git_hooks.public_router)
    # Runner endpoints authenticate with enrollment / per-runner tokens instead.
    public_router.include_router(runners.router)
    for module in AUTHENTICATED:
        api_router.include_router(module.router)
    return public_router, api_router
