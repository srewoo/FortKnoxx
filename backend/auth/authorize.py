"""Authorisation for every authenticated route (order from the tenancy plan, 1.3).

1. valid token or session cookie                            401
2. tenant exists and is active                              403
3. the role (and token kind/scopes) has the permission      403
4. the repository exists in the caller's tenant             404 - never reveals other tenants
5. restricted roles must be assigned to that repository     403
"""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException, Request, status

from .api_auth import require_api_auth
from .permissions import allowed
from .principal import DEFAULT_TENANT, Principal, set_current_principal
from .route_policy import FINDING, ROUTE_POLICY, SCAN, Rule

_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Not found")


def _raw_db() -> Any:
    from api import deps

    return deps.get_system_db()


def _param(request: Request, *names: str) -> str | None:
    for source in (request.path_params, request.query_params):
        for name in names:
            if source.get(name):
                return str(source[name])
    return None


async def _target_repo(request: Request, rule: Rule, principal: Principal) -> str | None:
    """The repository id this request is about, or None when the URL names none."""
    if rule.target == SCAN:
        collection, object_id = "scans", _param(request, "scan_id")
    elif rule.target == FINDING:
        collection, object_id = "vulnerabilities", _param(request, "finding_id", "vulnerability_id")
    else:
        return _param(request, "repo_id", "asset_id")
    query, wanted = {"id": object_id, "tenant_id": principal.tenant_id}, {"_id": 0, "repo_id": 1}
    doc = await _raw_db()[collection].find_one(query, wanted)
    if doc is None and rule.target == FINDING:
        doc = await _raw_db().pull_request_findings.find_one(query, wanted)
    if doc is None:
        raise _NOT_FOUND
    return doc.get("repo_id")


async def _check_repo(repo_id: str, principal: Principal) -> None:
    found = await _raw_db().repositories.find_one(
        {"id": repo_id, "tenant_id": principal.tenant_id}, {"_id": 0, "id": 1}
    )
    if found is None:
        raise _NOT_FOUND
    if not principal.can_see_repo(repo_id):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No access to this repository")


async def authorize(request: Request) -> Principal:
    """Router-level dependency: authenticate, bind the caller, enforce the route's rule."""
    principal = await require_api_auth(request)
    set_current_principal(principal)
    route = request.scope.get("route")
    rule = ROUTE_POLICY.get((request.method, getattr(route, "path", "")))
    if rule is None or not allowed(principal, rule.permission):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission denied")
    if rule.default_tenant_only and principal.tenant_id != DEFAULT_TENANT:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission denied")
    if rule.target and (repo_id := await _target_repo(request, rule, principal)):
        await _check_repo(repo_id, principal)
    return principal
