"""What must be true before a live scan is started, or run from the queue (ADR-021).

A registered target; a stored approval when it is production, naming every
step that does more than read; and, for those steps against a host that is
not private, a file published on the host.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from auth.permissions import allowed
from auth.principal import current_principal
from services import target_ownership
from services.approvals import ApprovalError, require_approval
from services.live_policy import DAST_ACTIVE, DAST_WRITE, is_intrusive, steps
from services.production_targets import targets_production
from services.target_guard import TargetGuardError, validate_target_url, verify_registered_dast_target
from services.target_url import canonical_url, origin_of


class LiveScanRefused(Exception):
    """A live scan that may not run; ``status_code`` and ``detail`` are the API answer."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code, self.detail = status_code, detail


async def registered_target(db: Any, repo_id: str, target_url: str | None) -> tuple[dict[str, Any], str]:
    try:
        return await verify_registered_dast_target(db, repo_id, target_url)
    except TargetGuardError as exc:
        raise LiveScanRefused(404 if "is not registered" in str(exc) else 400, str(exc)) from exc


def api_description(repo: dict[str, Any], target_url: str, requested: str | None) -> str | None:
    """The OpenAPI address a scan may fetch: the registered one, or one on the target's own origin."""
    registered = repo.get("openapi_url")
    wanted = requested or registered
    if not wanted:
        return None
    try:
        verified = validate_target_url(wanted, allow_private=bool(repo.get("allow_private_dast")))
        same_as_registered = bool(registered) and verified == canonical_url(registered)
        if not same_as_registered and origin_of(verified) != origin_of(target_url):
            raise TargetGuardError(
                "openapi_url must be on the registered target's origin, or the repository's registered one"
            )
    except TargetGuardError as exc:
        raise LiveScanRefused(400, str(exc)) from exc
    return verified


_LOGIN_ADDRESSES = (("form", "login_url"), ("oauth_client_credentials", "token_endpoint"))


def checked_login(
    repo: dict[str, Any], target_url: str, auth_config: dict[str, Any] | None
) -> dict[str, Any] | None:
    """Login settings from a request, their addresses held to the registered origin.

    A scanner sends the credentials to these addresses itself, outside the guarded client.
    """
    if not auth_config:
        return auth_config
    checked = dict(auth_config)
    for kind, field in _LOGIN_ADDRESSES:
        if settings := checked.get(kind):
            address = _login_address(repo, target_url, _settings(settings, kind).get(field), field)
            checked[kind] = {**settings, field: address}
    return checked


def _settings(settings: Any, kind: str) -> dict[str, Any]:
    if not isinstance(settings, dict):
        raise LiveScanRefused(400, f"{kind} must be an object")
    return settings


def _login_address(repo: dict[str, Any], target_url: str, url: Any, field: str) -> str:
    try:
        verified = validate_target_url(url, allow_private=bool(repo.get("allow_private_dast")))
    except TargetGuardError as exc:
        raise LiveScanRefused(400, f"{field}: {exc}") from exc
    if origin_of(verified) != origin_of(target_url):
        raise LiveScanRefused(400, f"{field} must be on the registered target's scheme, host and port")
    return verified


async def require_production_approval(
    db: Any, repo: dict[str, Any], *, authorization_id: str | None, action: str
) -> list[str]:
    """The actions the stored production approval names, or a refusal."""
    principal = current_principal()
    if principal is not None and not allowed(principal, "dast:run_prod"):
        raise LiveScanRefused(403, "Permission denied: dast:run_prod")
    try:
        approval = await require_approval(
            db, authorization_id, repo_id=repo["id"], environment="production", action=action
        )
    except ApprovalError as exc:
        raise LiveScanRefused(403, str(exc)) from exc
    return list(approval["scope"]["actions"])


async def _approved_steps(
    db: Any, repo: dict[str, Any], options: Mapping[str, Any], authorization_id: str | None
) -> list[str]:
    actions = await require_production_approval(db, repo, authorization_id=authorization_id, action="dast")
    missing = {name: needs - set(actions) for name, needs in steps(options).items()}
    missing = {name: needs for name, needs in missing.items() if needs}
    if missing:
        named = ", ".join(sorted(set().union(*missing.values())))
        raise LiveScanRefused(
            403,
            f"This is a production target and the approval does not name {named}. It is needed for: "
            f"{', '.join(missing)}. Ask an approver for an approval with those actions, or leave these checks off.",
        )
    return sorted({DAST_WRITE, DAST_ACTIVE} & set(actions))


async def proof_needed(db: Any, repo: dict[str, Any], target_url: str) -> str | None:
    """``None`` when control of the target is shown or not needed, else what to publish and where."""
    if await asyncio.to_thread(target_ownership.status, repo, target_url) != "unverified":
        return None
    challenge = repo.get("target_verification") or {}
    if challenge.get("host") != (urlsplit(target_url).hostname or "").lower():
        challenge = target_ownership.new_challenge(target_url)
        await db.repositories.update_one({"id": repo["id"]}, {"$set": {"target_verification": challenge}})
    how = target_ownership.instructions(challenge, target_url)
    return (
        "Control of this target has not been shown, so only passive, read-only checks may run against it. "
        f"Publish a file at {how['publish_at']} containing exactly {how['with_content']} , then call "
        f"POST /api/repositories/{repo['id']}/target-verification/check . The proof is valid for 30 days."
    )


async def authorise(
    db: Any,
    repo: dict[str, Any],
    target_url: str,
    options: Mapping[str, Any],
    authorization_id: str | None,
) -> list[str]:
    """The ``production_steps`` the scan may take; raises ``LiveScanRefused``."""
    approved: list[str] = []
    if await targets_production(db, repo, target_url):
        approved = await _approved_steps(db, repo, options, authorization_id)
    if is_intrusive(options) and (reason := await proof_needed(db, repo, target_url)):
        raise LiveScanRefused(409, reason)
    return approved
