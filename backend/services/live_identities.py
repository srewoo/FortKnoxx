"""Log in a repository's saved test users for one live scan."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

import httpx

from engines.api_testing.credential_store import CredentialStoreUnavailable, FernetCipher
from engines.api_testing.egress import EgressBlocked, EgressPolicy
from engines.api_testing.http import build_client
from engines.api_testing.identities import Identity
from engines.api_testing.identity_store import load_identities
from engines.api_testing.recipes import AuthMaterial, BrowserLogin, LoginFailed, login
from engines.api_testing.verify_login import failed_check
from engines.feature_tiers import experimental_enabled

logger = logging.getLogger(__name__)


class LiveIdentityError(RuntimeError):
    """The saved users can't be used. The message is safe to show and names no secret."""


def choose(identities: list[Identity]) -> dict[str, Identity]:
    """Two normal users to compare, and an administrator if there is one, in the order they were added."""
    users = [i for i in identities if i.role != "admin"]
    admins = [i for i in identities if i.role == "admin"]
    if len(users) < 2:
        raise LiveIdentityError(
            "Add two test users with the role user. Access checks compare what each can reach"
        )
    # Peers: the first two with the same role and the same application tenant (ADR-024).
    groups: dict[tuple[str, str | None], list[Identity]] = {}
    for user in users:
        groups.setdefault((user.role, user.app_tenant), []).append(user)
    pair = next((g for g in groups.values() if len(g) >= 2), None)
    if pair is None:
        raise LiveIdentityError(
            "Add two test users with the same role and the same tenant. Access checks compare what each can reach"
        )
    chosen = {"primary": pair[0], "secondary": pair[1]}
    return {**chosen, "admin": admins[0]} if admins else chosen


def auth_config(identity: Identity, material: AuthMaterial) -> dict[str, Any]:
    """The form the probes read. ``identity`` lets the access tests log in again when a session ends."""
    headers = dict(material.headers)
    token = headers.get("Authorization", "")
    if token.startswith("Bearer "):  # the token checks look for it here
        del headers["Authorization"]
    return {
        "bearer_token": token.removeprefix("Bearer ") if token.startswith("Bearer ") else None,
        "headers": headers,
        "cookie": "; ".join(f"{name}={value}" for name, value in material.cookies.items()),
        "user_id": identity.user_id,
        "identity": identity,
    }


def _left_to_the_worker(chosen: dict[str, Identity]) -> dict[str, dict[str, Any]] | None:
    """A browser login takes too long, and may use a one-time code up, to be done twice."""
    if not any(isinstance(i.recipe, BrowserLogin) for i in chosen.values()):
        return None
    if not experimental_enabled("browser_login"):
        raise LiveIdentityError("A test user needs browser login, which is off (FORTKNOXX_EXPERIMENTAL).")
    return {part: {"identity": identity} for part, identity in chosen.items()}


async def log_in(
    db: Any, repo: dict[str, Any], base_url: str, *, later: bool = False
) -> dict[str, dict[str, Any]]:
    """``{"primary": auth_config, "secondary": …, "admin": …}``. Kept in memory only.

    ``later``: the scan is queued and its worker logs in; browser users are then only checked here.
    """
    try:
        chosen = choose(await load_identities(db, repo["id"], FernetCipher()))
    except CredentialStoreUnavailable as exc:
        raise LiveIdentityError(str(exc)) from exc
    if later and (unchecked := _left_to_the_worker(chosen)) is not None:
        return unchecked
    policy = EgressPolicy(
        scan_id=f"login-{repo['id']}",
        allowed_hosts={(urlparse(base_url).hostname or "").lower()},
        allow_private=bool(repo.get("allow_private_dast")),
        rate_per_s=5,
        burst=5,
    )
    configs = {}
    async with build_client(policy) as client:
        for part, identity in chosen.items():
            try:
                material = await login(identity.recipe, client)
                reason = await failed_check(identity, material, client)
                if reason:
                    raise LoginFailed(reason)
                if isinstance(identity.recipe, BrowserLogin):
                    identity.login.renew(material)  # the scan's sessions use it instead of logging in again
                configs[part] = auth_config(identity, material)
            except (LoginFailed, EgressBlocked) as exc:
                raise LiveIdentityError(f"Test user {identity.name} could not log in: {exc}") from exc
            except httpx.HTTPError as exc:
                reason = type(exc).__name__
                raise LiveIdentityError(f"Test user {identity.name} could not log in: {reason}") from exc
    return configs
