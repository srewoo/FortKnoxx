"""Test-identity management for live API tests (PRD F5, task 2.1).

Secrets are encrypted at rest (ADR-010) and never returned: every response
uses ``public_view``. Recipe URLs must stay on the repository's registered
target host. ``POST …/test`` performs a real login through the guarded
client and returns only masked material.
"""

from __future__ import annotations

import logging
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from api import deps
from engines.api_testing import identity_store as store
from engines.api_testing.credential_store import CredentialStoreUnavailable, FernetCipher, mask
from engines.api_testing.egress import EgressBlocked, EgressPolicy
from engines.api_testing.http import build_client
from engines.api_testing.recipes import LoginFailed, login
from services.audit_writer import record_audit

router = APIRouter(tags=["identities"])
logger = logging.getLogger(__name__)


class IdentityCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    role: Literal["user", "admin"] = "user"
    user_id: str | None = Field(default=None, max_length=256)
    recipe: dict[str, Any]


def _cipher() -> FernetCipher:
    try:
        return FernetCipher()
    except CredentialStoreUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


async def _repo_hosts(db: Any, repo_id: str) -> tuple[dict[str, Any], set[str]]:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    target = repo.get("target_url") or repo.get("dast_url") or repo.get("url") or ""
    host = (urlparse(str(target)).hostname or "").lower()
    return repo, {host} if host else set()


@router.post("/repositories/{repo_id}/identities", status_code=status.HTTP_201_CREATED)
async def create_identity(repo_id: str, payload: IdentityCreate, db=Depends(deps.get_db)) -> dict[str, Any]:
    _repo, hosts = await _repo_hosts(db, repo_id)
    cipher = _cipher()
    try:
        store.check_recipe_hosts(payload.recipe, hosts)
        doc = await store.create_identity(db, repo_id, name=payload.name, role=payload.role,
                                          user_id=payload.user_id, recipe=payload.recipe, cipher=cipher)
    except (ValidationError, store.RecipeHostError) as exc:
        # ValidationError text can echo input values; return field locations only.
        detail = [".".join(map(str, e["loc"])) + ": " + e["msg"] for e in exc.errors()] \
            if isinstance(exc, ValidationError) else str(exc)
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail) from exc
    await record_audit(action="identity.created", target_type="identity", target_id=doc["id"],
                       diff={"repo_id": repo_id, "name": payload.name, "kind": payload.recipe.get("kind")})
    return store.to_public(doc)


@router.get("/repositories/{repo_id}/identities")
async def list_identities(repo_id: str, db=Depends(deps.get_db)) -> list[dict[str, Any]]:
    await _repo_hosts(db, repo_id)
    return [store.to_public(d) for d in await store.list_identities(db, repo_id)]


@router.delete("/repositories/{repo_id}/identities/{identity_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_identity(repo_id: str, identity_id: str, db=Depends(deps.get_db)) -> Response:
    if not await store.delete_identity(db, repo_id, identity_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Identity not found")
    await record_audit(action="identity.deleted", target_type="identity", target_id=identity_id,
                       diff={"repo_id": repo_id})
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/repositories/{repo_id}/identities/{identity_id}/test")
async def test_identity(repo_id: str, identity_id: str, db=Depends(deps.get_db)) -> dict[str, Any]:
    repo, hosts = await _repo_hosts(db, repo_id)
    doc = await store.get_identity_doc(db, repo_id, identity_id)
    if not doc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Identity not found")
    identity = store.to_identity(doc, _cipher())
    policy = EgressPolicy(scan_id=f"identity-test-{identity_id}", allowed_hosts=hosts,
                          allow_private=bool(repo.get("allow_private_dast")), rate_per_s=2, burst=2)
    try:
        async with build_client(policy) as client:
            material = await login(identity.recipe, client)
    except (LoginFailed, EgressBlocked) as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "headers": {k: mask(v) for k, v in material.headers.items()},
        "cookies": sorted(material.cookies),
        "expires_at": material.expires_at,
    }
