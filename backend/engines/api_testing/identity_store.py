"""Persistence of test identities per repository (ADR-009, ADR-010; task 2.1).

Collection ``api_identities``: ``{id, repo_id, name, role, user_id, recipe
(sealed), created_at}``. Every read and write is scoped by ``repo_id``.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from engines.api_testing.credential_store import CredentialCipher, public_view, seal, unseal
from engines.api_testing.identities import Identity, parse_recipe

COLLECTION = "api_identities"
_URL_FIELDS = ("login_url", "token_url", "totp_url", "check_url")
# Identity providers a browser login may type credentials into; only the operator can list them.
IDP_HOSTS_ENV = "FORTKNOXX_LOGIN_IDP_HOSTS"


class RecipeHostError(ValueError):
    """A recipe URL points outside the repository's registered target."""


def check_recipe_hosts(recipe: dict[str, Any], allowed_hosts: set[str]) -> None:
    """Login/token URLs must stay on the registered target (no SSRF via identities)."""
    for key in _URL_FIELDS:
        url = recipe.get(key)
        if not url:
            continue
        parsed = urlparse(str(url))
        if parsed.scheme not in ("http", "https") or (parsed.hostname or "").lower() not in allowed_hosts:
            raise RecipeHostError(f"{key} must use http(s) on the registered target host")
    listed = {h.strip().lower() for h in os.environ.get(IDP_HOSTS_ENV, "").split(",") if h.strip()}
    named = recipe.get("identity_hosts")
    if isinstance(named, list) and not {str(h) for h in named} <= listed:
        raise RecipeHostError(f"identity_hosts may only name hosts the operator listed in {IDP_HOSTS_ENV}")


def to_public(doc: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": doc["id"],
        "repo_id": doc["repo_id"],
        "name": doc["name"],
        "role": doc.get("role", "user"),
        "app_tenant": doc.get("app_tenant"),
        "user_id": doc.get("user_id"),
        "recipe": public_view(doc.get("recipe") or {}),
        "created_at": doc.get("created_at"),
    }


async def create_identity(db: Any, repo_id: str, *, name: str, role: str, user_id: str | None,
                          recipe: dict[str, Any], cipher: CredentialCipher,
                          app_tenant: str | None = None) -> dict[str, Any]:  # fmt: skip
    parse_recipe(recipe)  # validates kind and fields
    doc = {
        "id": f"idn_{uuid.uuid4().hex}",
        "repo_id": repo_id,
        "name": name,
        "role": role,
        "app_tenant": app_tenant,
        "user_id": user_id,
        "recipe": seal(recipe, cipher),
        "created_at": datetime.now(UTC).isoformat(),
    }
    await db[COLLECTION].insert_one(dict(doc))
    return doc


async def list_identities(db: Any, repo_id: str) -> list[dict[str, Any]]:
    return await db[COLLECTION].find({"repo_id": repo_id}, {"_id": 0}).to_list(100)


async def get_identity_doc(db: Any, repo_id: str, identity_id: str) -> dict[str, Any] | None:
    return await db[COLLECTION].find_one({"id": identity_id, "repo_id": repo_id}, {"_id": 0})


async def update_identity(db: Any, repo_id: str, identity_id: str, changes: dict[str, Any]) -> dict[str, Any] | None:
    """Change the role or the application tenant. Both change what a scan expects, so the caller audits it."""
    await db[COLLECTION].update_one({"id": identity_id, "repo_id": repo_id}, {"$set": changes})
    return await get_identity_doc(db, repo_id, identity_id)


async def delete_identity(db: Any, repo_id: str, identity_id: str) -> bool:
    result = await db[COLLECTION].delete_one({"id": identity_id, "repo_id": repo_id})
    return bool(getattr(result, "deleted_count", 0))


def to_identity(doc: dict[str, Any], cipher: CredentialCipher) -> Identity:
    recipe = parse_recipe(unseal(doc["recipe"], cipher))
    return Identity(name=doc["name"], role=doc.get("role", "user"), recipe=recipe, user_id=doc.get("user_id"),
                    app_tenant=doc.get("app_tenant"))  # fmt: skip


async def load_identities(db: Any, repo_id: str, cipher: CredentialCipher) -> list[Identity]:
    """All stored identities of a repository, decrypted, for one scan's use only."""
    return [to_identity(doc, cipher) for doc in await list_identities(db, repo_id)]
