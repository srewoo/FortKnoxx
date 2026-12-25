"""Changing a repository's live target: who may relabel production or open private addresses (ADR-021)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from auth.permissions import allowed
from auth.principal import current_principal
from services.audit_writer import record_audit
from services.live_authorization import LiveScanRefused
from services.production_targets import PRODUCTION, is_production_repo, live_url, shares_production
from services.target_guard import TargetGuardError, validate_target_url
from services.target_url import host_of, origin_of


def _addresses(doc: Mapping[str, Any]) -> set[str]:
    """``host:port`` of the addresses a scan would connect to."""
    urls = (doc.get("target_url"), doc.get("openapi_url"))
    return {urlsplit(str(url)).netloc.lower().rpartition("@")[2] for url in urls if url}


def _require(permission: str, why: str) -> None:
    principal = current_principal()
    if principal is not None and not allowed(principal, permission):
        raise LiveScanRefused(403, f"Permission denied: {permission}. {why}")


def _moves_production(repo: Mapping[str, Any], update: Mapping[str, Any]) -> bool:
    """True when a change would send scans of a production target somewhere else."""
    if update["target_environment"] != PRODUCTION:
        return True
    if origin_of(update["target_url"]) != origin_of(live_url(repo)):
        return True
    spec = update["openapi_url"]
    if not spec or spec == repo.get("openapi_url"):
        return False
    return origin_of(spec) != origin_of(update["target_url"])


async def _check_environment(db: Any, repo: Mapping[str, Any], update: Mapping[str, Any]) -> None:
    if is_production_repo(repo):
        if _moves_production(repo, update):
            _require(
                "dast:run_prod", "Only an admin or security lead may move a target away from production."
            )
    elif update["target_environment"] != PRODUCTION and await shares_production(
        db, repo["id"], update["target_url"]
    ):
        _require("dast:run_prod", f"{host_of(update['target_url'])} is a production server.")


def _check_private(repo: Mapping[str, Any], update: Mapping[str, Any]) -> bool:
    """True when this change opens a new private destination, which only some may do."""
    if not update["allow_private_dast"]:
        return False
    opens = not repo.get("allow_private_dast") or bool(_addresses(update) - _addresses(repo))
    if opens:
        _require("dast:allow_private", "Only an admin or security lead may allow private addresses.")
    return opens


def _validated(url: str, allow_private: bool) -> str:
    try:
        return validate_target_url(url, allow_private=allow_private)
    except TargetGuardError as exc:
        hint = "" if allow_private else " (an admin or security lead can allow private addresses)"
        raise LiveScanRefused(400, f"{exc}{hint}") from exc


async def _audit_addresses(repo: Mapping[str, Any], update: Mapping[str, Any]) -> None:
    keys = ("target_url", "openapi_url")
    old = {key: repo.get(key) for key in keys}
    new = {key: update[key] for key in keys}
    if old["target_url"] and old != new:
        await record_audit(action="repository.target_changed", target_type="repository",
                           target_id=repo["id"], diff={"old": old, "new": new})  # fmt: skip


async def _audit(repo: Mapping[str, Any], update: Mapping[str, Any], opens_private: bool) -> None:
    await _audit_addresses(repo, update)
    old, new = repo.get("target_environment"), update["target_environment"]
    if old != new:
        await record_audit(action="repository.target_environment_changed", target_type="repository",
                           target_id=repo["id"], diff={"old": old, "new": new, "target_url": update["target_url"]})  # fmt: skip
    if opens_private:
        await record_audit(action="repository.private_targets_allowed", target_type="repository",
                           target_id=repo["id"], diff={"old": bool(repo.get("allow_private_dast")), "new": True,
                                                       "target_url": update["target_url"]})  # fmt: skip


async def register_target(
    db: Any,
    repo: Mapping[str, Any],
    *,
    target_url: str,
    openapi_url: str | None,
    environment: str | None,
    allow_private: bool | None,
) -> dict[str, Any]:
    """Store the live target; raises ``LiveScanRefused``. ``None`` keeps the stored environment or flag."""
    private = bool(repo.get("allow_private_dast")) if allow_private is None else allow_private
    update = {
        "target_url": _validated(target_url, private),
        "allow_private_dast": private,
        "openapi_url": _validated(openapi_url, private) if openapi_url else None,
        # A target whose environment nobody stated is treated as production.
        "target_environment": environment or repo.get("target_environment") or PRODUCTION,
    }
    await _check_environment(db, repo, update)
    opens_private = _check_private(repo, update)
    await db.repositories.update_one({"id": repo["id"]}, {"$set": update})
    await _audit(repo, update, opens_private)
    return update


def require_delete_permission(repo: Mapping[str, Any] | None) -> None:
    """Deleting a production repository and adding it again would drop its label."""
    if repo and is_production_repo(repo):
        _require("dast:run_prod", "Only an admin or security lead may delete a production repository.")
