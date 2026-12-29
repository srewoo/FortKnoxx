"""Test-identity management for live API tests (PRD F5, task 2.1).

Secrets are encrypted at rest (ADR-010) and never returned: every response
uses ``public_view``. Recipe URLs must stay on the repository's registered
target host. ``POST …/test`` performs a real login through the guarded
client, checks that the session really is signed in, and returns only
masked material.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from api import deps
from engines.api_testing import identity_store as store
from engines.api_testing.credential_store import CredentialStoreUnavailable, FernetCipher, mask
from engines.api_testing.egress import EgressPolicy
from engines.api_testing.expected.model import ROLE_NAME
from engines.api_testing.http import build_client
from engines.api_testing.identities import IdentitySession
from engines.api_testing.recipe_models import BrowserLogin
from engines.api_testing.verify_login import VerifyContext, verify
from services import browser_identity
from services.api_catalog import known_routes
from services.audit_writer import record_audit
from services.live_authorization import LiveScanRefused

router = APIRouter(tags=["identities"])
logger = logging.getLogger(__name__)
_TENANT = r"^[A-Za-z0-9_.:-]+$"


class IdentityCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    role: str = Field(default="user", pattern=ROLE_NAME)  # a name the declaration can hold (ADR-024)
    app_tenant: str | None = Field(default=None, min_length=1, max_length=64, pattern=_TENANT)
    user_id: str | None = Field(default=None, max_length=256)
    recipe: dict[str, Any]

    @field_validator("role")
    @classmethod
    def _not_reserved(cls, role: str) -> str:
        if role == "anonymous":
            raise ValueError("'anonymous' is built in")
        return role


class IdentityUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str | None = Field(default=None, pattern=ROLE_NAME)
    app_tenant: str | None = Field(default=None, min_length=1, max_length=64, pattern=_TENANT)

    _not_reserved = field_validator("role")(IdentityCreate._not_reserved.__func__)  # type: ignore[attr-defined]


class IdentityTest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization_id: str | None = Field(default=None, max_length=128)  # needed for a browser login on production


def _cipher() -> FernetCipher:
    try:
        return FernetCipher()
    except CredentialStoreUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


async def _repo_hosts(db: Any, repo_id: str) -> tuple[dict[str, Any], set[str]]:
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Repository not found")
    target = repo.get("target_url") or repo.get("dast_url") or ""
    host = (urlparse(str(target)).hostname or "").lower()
    return repo, {host} if host else set()


@router.post("/repositories/{repo_id}/identities", status_code=status.HTTP_201_CREATED)
async def create_identity(repo_id: str, payload: IdentityCreate, db=Depends(deps.get_db)) -> dict[str, Any]:
    _repo, hosts = await _repo_hosts(db, repo_id)
    cipher = _cipher()
    if payload.recipe.get("kind") == "browser_login" and not browser_identity.enabled():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, browser_identity.OFF)
    try:
        store.check_recipe_hosts(payload.recipe, hosts)
        doc = await store.create_identity(db, repo_id, name=payload.name, role=payload.role,
                                          user_id=payload.user_id, recipe=payload.recipe, cipher=cipher,
                                          app_tenant=payload.app_tenant)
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


@router.patch("/repositories/{repo_id}/identities/{identity_id}")
async def update_identity(
    repo_id: str, identity_id: str, payload: IdentityUpdate, db=Depends(deps.get_db)
) -> dict[str, Any]:
    """Role and application tenant decide what a scan expects this user to reach, so a change is audited."""
    changes = payload.model_dump(exclude_unset=True)
    if changes.get("role", "") is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "role: cannot be empty")
    if not await store.get_identity_doc(db, repo_id, identity_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Identity not found")
    doc = await store.update_identity(db, repo_id, identity_id, changes) if changes else None
    doc = doc or await store.get_identity_doc(db, repo_id, identity_id)
    await record_audit(action="identity.updated", target_type="identity", target_id=identity_id,
                       diff={"repo_id": repo_id, **changes})  # fmt: skip
    return store.to_public(doc or {})


@router.delete("/repositories/{repo_id}/identities/{identity_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_identity(repo_id: str, identity_id: str, db=Depends(deps.get_db)) -> Response:
    if not await store.delete_identity(db, repo_id, identity_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Identity not found")
    await record_audit(action="identity.deleted", target_type="identity", target_id=identity_id,
                       diff={"repo_id": repo_id})
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/repositories/{repo_id}/identities/{identity_id}/test")
async def test_identity(
    repo_id: str, identity_id: str, payload: IdentityTest | None = None, db=Depends(deps.get_db)
) -> dict[str, Any]:
    repo, hosts = await _repo_hosts(db, repo_id)
    doc = await store.get_identity_doc(db, repo_id, identity_id)
    if not doc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Identity not found")
    identity = store.to_identity(doc, _cipher())
    policy = EgressPolicy(
        scan_id=f"identity-test-{identity_id}",
        allowed_hosts=hosts,
        allow_private=bool(repo.get("allow_private_dast")),
        rate_per_s=10,
        burst=10,
    )
    context = VerifyContext(
        base_url=_base_url(repo, identity.recipe),
        routes=await known_routes(db, repo_id),
        is_production=str(repo.get("target_environment") or "").lower() == "production",
    )
    async with build_client(policy) as client:
        if isinstance(identity.recipe, BrowserLogin):
            authorization = payload.authorization_id if payload else None
            return await _browser_test(db, repo, identity_id, identity, client, context, authorization)
        session = IdentitySession(identity, client)
        record = await verify(session, context)
        outcome = {"ok": record.state == "verified", "login_state": record.state, "reason": record.reason}
        if not outcome["ok"]:
            outcome["error"] = record.reason
        if record.state == "failed":
            return outcome
        material = await session.ensure()
    return {
        **outcome,
        "headers": {k: mask(v) for k, v in material.headers.items()},
        "cookies": sorted(material.cookies),
        "expires_at": material.expires_at,
    }


async def _browser_test(
    db: Any, repo: dict[str, Any], identity_id: str, identity: Any, client: Any, context: VerifyContext,
    authorization_id: str | None,
) -> dict[str, Any]:  # fmt: skip
    try:
        return await browser_identity.test_login(db, repo, identity_id, identity, client, context,
                                                 authorization_id=authorization_id)  # fmt: skip
    except LiveScanRefused as exc:
        raise HTTPException(exc.status_code, exc.detail) from exc
    except browser_identity.TooMany as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, str(exc)) from exc


def _base_url(repo: dict[str, Any], recipe: Any) -> str:
    """Where to look for a signed-in page: the registered target, else the login address's site."""
    target = repo.get("target_url") or repo.get("dast_url")
    if target:
        return str(target)
    login_url = urlparse(str(getattr(recipe, "login_url", None) or getattr(recipe, "token_url", None)
                             or repo.get("url") or ""))  # fmt: skip
    return f"{login_url.scheme}://{login_url.netloc}"
