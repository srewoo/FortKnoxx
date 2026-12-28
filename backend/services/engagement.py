"""What a scan was asked to do and on whose authority, written once when it starts (ADR-028).

A report prints these facts as they were at the start. They are never filled in
later from the repository's current settings: a scan without this record is
reported as "engagement not recorded" and cannot be signed.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from auth.principal import current_principal
from engines.api_testing.ingest.model import mask_url
from services import target_ownership

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
_OPTION_KEYS = ("profile", "scan_type", "enable_zap", "enable_nuclei", "enable_schemathesis", "enable_dom_xss",
                "enable_nosql", "enable_jwt_tampering", "enable_write_access", "enable_access_suite",
                "injection_classes", "max_crawl_pages", "tier", "categories", "provider", "budget", "max_tests")  # fmt: skip


def _requester() -> dict[str, Any]:
    principal = current_principal()
    if principal is None:
        return {"token_id": None, "principal_kind": "not recorded", "role": None, "person": None}
    person = f"user:{principal.user_id}" if principal.user_id else f"token:{principal.token_id}"
    return {"token_id": principal.token_id, "principal_kind": principal.kind,
            "role": getattr(principal.role, "value", str(principal.role)), "person": person}  # fmt: skip


def _safe_url(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return mask_url(url)
    except ValueError:
        return "(address not shown)"


def _identities(users: Mapping[str, Any] | None, source: str) -> list[dict[str, Any]]:
    """Which test users the scan had. Never a recipe, a password or a token."""
    return [
        {"name": part, "source": source, "login_verified": "unknown"}
        for part, config in (users or {}).items()
        if config
    ]


def _approval(approval: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    if not approval:
        return []
    scope = approval.get("scope") or {}
    return [{"id": approval.get("id"), "actions": list(scope.get("actions") or []),
             "environment": scope.get("environment"), "approver": approval.get("approver"),
             "reason": str(approval.get("reason") or "")[:500], "expires_at": approval.get("expires_at")}]  # fmt: skip


def for_live(
    kind: str, repo: Mapping[str, Any], url: str, *, options: Mapping[str, Any] | None = None,
    users: Mapping[str, Any] | None = None, saved_identities: bool = False,
    approval: Mapping[str, Any] | None = None, scope: Mapping[str, Any] | None = None,
) -> dict[str, Any]:  # fmt: skip
    """The record for a live or agent scan. Resolves the target's host, as the start route already did."""
    environment = repo.get("target_environment")
    proof = repo.get("target_verification") or {}
    status = target_ownership.status(dict(repo), url)
    return {
        "schema_version": SCHEMA_VERSION, "kind": kind, "execution": "server",
        "requested_by": _requester(), "requested_at": datetime.now(UTC).isoformat(),
        "target": {"url": _safe_url(url), "environment": environment or "production",
                   "environment_source": "repository setting" if environment else "not labelled: treated as production"},
        "control_proof": {"status": status, "host": proof.get("host") if status == "verified" else None,
                          "verified_at": proof.get("verified_at") if status == "verified" else None},
        "approvals": _approval(approval),
        "identities": _identities(users, "saved" if saved_identities else "inline"),
        "scope": dict(scope) if scope else None,
        "options": {k: options[k] for k in _OPTION_KEYS if options and options.get(k) is not None},
    }  # fmt: skip


def for_repository(repo: Mapping[str, Any], *, options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION, "kind": "repository", "execution": "server",
        "requested_by": _requester(), "requested_at": datetime.now(UTC).isoformat(),
        "target": {"repo_url": _safe_url(repo.get("url") or repo.get("repo_url")), "branch": repo.get("branch")},
        "control_proof": {"status": "not_required", "host": None, "verified_at": None},
        "approvals": [], "identities": [], "scope": None,
        "options": {k: options[k] for k in _OPTION_KEYS if options and options.get(k) is not None},
    }  # fmt: skip


async def approval_named(db: Any, authorization_id: str | None) -> dict[str, Any] | None:
    if not authorization_id:
        return None
    return await db.approvals.find_one({"id": authorization_id}, {"_id": 0})


async def record_live(db: Any, doc: dict[str, Any], kind: str, repo: Mapping[str, Any], url: str,
                      authorization_id: str | None = None, **facts: Any) -> None:  # fmt: skip
    """Put the record on ``doc`` before it is stored. A failure here is logged and never stops the scan;
    the report then says the engagement was not recorded."""
    try:
        approval = await approval_named(db, authorization_id)
        doc["engagement"] = for_live(kind, repo, url, approval=approval, **facts)
    except Exception:  # noqa: BLE001 - the scan matters more than its paperwork
        logger.exception("engagement not recorded for scan %s", doc.get("id"))
