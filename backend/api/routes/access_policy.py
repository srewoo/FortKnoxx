"""Expected access: who should be able to reach which route of the tested application (ADR-024).

A draft changes nothing a scan does. Only an activated version is applied, and a change that
lets more people in must be activated by someone who did not edit the draft.
"""

from __future__ import annotations

from typing import Any

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from api import deps
from api.routes.approvals import _require_approver
from auth.api_auth import require_api_auth
from auth.principal import Principal
from engines.api_testing.expected import AccessPolicy
from engines.feature_tiers import require_experimental
from services import access_policy_store as store
from services.audit_writer import record_audit

router = APIRouter(tags=["access-policy"], dependencies=[Depends(require_experimental(store.FEATURE))])
BASE = "/repositories/{repo_id}/access-policy"
_KINDS = "unexpected_access|unexpected_denial|as_declared|inconclusive|not_tested|undeclared"


class DraftRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document: dict[str, Any]
    revision: int = Field(ge=0)


class FromScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1, max_length=128)


class ActivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: int = Field(ge=1)
    reason: str = Field(min_length=10, max_length=1000)


def _person(principal: Principal) -> str:
    """ADR-020's rule for "the same person": the user when known, else the token."""
    return f"user:{principal.user_id}" if principal.user_id else f"token:{principal.token_id}"


async def _repo(db: Any, repo_id: str) -> None:
    if not await db.repositories.find_one({"id": repo_id}, {"_id": 0, "id": 1}):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")


def _version(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    if doc is None:
        return None
    keep = ("number", "source", "document", "created_at", "approved_by", "approved_at", "reason", "loosens")
    return {key: doc.get(key) for key in keep}


def _draft(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    if doc is None:
        return None
    return {key: doc.get(key) for key in ("revision", "document", "editors", "source", "updated_at")}


@router.get(BASE)
async def read_policy(repo_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    await _repo(db, repo_id)
    view = await store.view(db, repo_id)
    return {
        "active": _version(view["active"]),
        "draft": _draft(view["draft"]),
        "loosens": view["loosens"],
        "problems": view["problems"],
        # Without an active version a scan has no stated intent to compare with.
        "basis": "declared" if view["active"] else "inferred",
    }


@router.put(f"{BASE}/draft")
async def save_draft(
    repo_id: str,
    payload: DraftRequest,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    await _repo(db, repo_id)
    try:
        policy = AccessPolicy.model_validate(payload.document)
    except ValidationError as exc:
        # The messages name the field and the rule broken, never the value sent.
        detail = [".".join(map(str, e["loc"])) + ": " + e["msg"] for e in exc.errors()]
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail) from exc
    try:
        await store.save_draft(db, repo_id, policy, revision=payload.revision, editor=_person(principal))
    except store.StaleDraft as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    view = await store.view(db, repo_id)
    return {"draft": _draft(view["draft"]), "loosens": view["loosens"], "problems": view["problems"]}


@router.post(f"{BASE}/draft/from-scan")
async def draft_from_scan(
    repo_id: str,
    payload: FromScanRequest,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    """Pre-fill restrictions a scan really saw. Anything that would accept an access is only suggested."""
    await _repo(db, repo_id)
    try:
        document, suggestions = await store.draft_from_scan(db, repo_id, payload.scan_id, _person(principal))
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    view = await store.view(db, repo_id)
    return {"draft": _draft(view["draft"]), "loosens": view["loosens"], "suggestions": suggestions}


@router.delete(f"{BASE}/draft", status_code=status.HTTP_204_NO_CONTENT)
async def discard_draft(repo_id: str, db=Depends(deps.get_db)) -> Response:
    await _repo(db, repo_id)
    await store.discard_draft(db, repo_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(f"{BASE}/activate")
async def activate(
    repo_id: str,
    payload: ActivateRequest,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    _require_approver(principal)
    await _repo(db, repo_id)
    try:
        version = await store.activate(
            db, repo_id, revision=payload.revision, approver=_person(principal), reason=payload.reason
        )
    except store.StaleDraft as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except store.NotAllowed as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc
    await record_audit(
        action="access_policy.activated",
        target_type="repository",
        target_id=repo_id,
        diff={"number": version["number"], "loosens": len(version["loosens"]), "reason": payload.reason},
    )
    return {"active": _version(version)}


@router.get(f"{BASE}/export")
async def export_policy(repo_id: str, db=Depends(deps.get_db)) -> Response:
    await _repo(db, repo_id)
    try:
        current = await store.active(db, repo_id)
    except store.BrokenPointer as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    if current is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No declaration has been activated")
    text = yaml.safe_dump(current["document"], sort_keys=False, allow_unicode=True)
    return Response(text, media_type="text/yaml")


@router.get(f"{BASE}/results")
async def read_results(
    repo_id: str,
    scan_id: str = Query(min_length=1, max_length=128),
    kind: str | None = Query(default=None, pattern=f"^({_KINDS})$"),
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    scan = await db.scans.find_one({"id": scan_id, "repo_id": repo_id}, {"_id": 0, "access_suite": 1})
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    page = await store.results(db, repo_id, scan_id, kind=kind, limit=limit, offset=offset)
    expected = ((scan.get("access_suite") or {}).get("expected_access")) or {}
    return {
        **page,
        "policy_number": expected.get("policy_number"),
        "basis": expected.get("basis", "inferred"),
        "tenant_isolation": expected.get("tenant_isolation"),
        "rules_matching_no_route": expected.get("rules_matching_no_route") or [],
        "route_leads": expected.get("route_leads"),
    }
