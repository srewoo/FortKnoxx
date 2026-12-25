"""The tenant's destinations. Every function takes a tenant-scoped database."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import Field, SecretStr

from services.audit_writer import record_audit
from services.notify import queue
from services.notify.jira import client_for, links
from services.notify.jira.check import problems
from services.notify.jira.client import JiraError
from services.notify.kinds import ConfigError, prepare
from services.notify.models import Destination, DestinationKind, Detail, EventName, Rule, Strict
from services.notify.outbound import Outbound
from services.stored_secrets import UnreadableSecretError, seal, unseal

__all__ = ["ConfigError", "DestinationInput", "DestinationNotFound", "create", "delete", "get",
           "list_destinations", "secret_of", "update"]  # fmt: skip

MAX_DESTINATIONS = 50


class DestinationNotFound(LookupError):
    pass


class DestinationInput(Strict):
    name: str = Field(min_length=1, max_length=80)
    kind: DestinationKind
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    secret: SecretStr | None = Field(default=None, min_length=1, max_length=4000)  # write-only
    rules: list[Rule] = Field(default_factory=list, max_length=200)


def secret_of(doc: dict[str, Any]) -> str | None:
    """The plain secret of a stored destination; raises UnreadableSecretError."""
    return unseal(doc.get("secret"))


def _view(doc: dict[str, Any]) -> Destination:
    return Destination.model_validate({**doc, "has_secret": bool(doc.get("secret"))})


def _audited(doc: dict[str, Any]) -> dict[str, Any]:
    """For the audit log: no secret, and no URL or address that could hold one."""
    config = doc.get("config") or {}
    host = config.get("url_host") or config.get("host")
    if not host and (url := config.get("url") or config.get("api_base")):
        host = url.split("//", 1)[-1].split("/", 1)[0].split("?", 1)[0]
    kept = {name: doc.get(name) for name in ("name", "kind", "enabled", "rules")}
    return {**kept, "host": host, "recipients": len(config.get("to") or [])}


async def _check_rules(db: Any, kind: DestinationKind, rules: list[Rule]) -> None:
    repo_ids = [rule.repo_id for rule in rules]
    if len(repo_ids) != len(set(repo_ids)):
        raise ConfigError("Only one rule per repository, and one for all others")
    for rule in rules:
        if rule.repo_id and not await db.repositories.find_one({"id": rule.repo_id}, {"_id": 0, "id": 1}):
            raise ConfigError(f"Unknown repository {rule.repo_id!r}")
        if kind is DestinationKind.JIRA and set(rule.events) - {EventName.FINDING_NEW_HIGH}:
            raise ConfigError("Jira opens issues for new findings only (finding.new_high)")
        if kind is DestinationKind.JIRA and rule.events and not rule.jira:
            raise ConfigError("A Jira rule needs a project")
        if kind is not DestinationKind.JIRA and (rule.jira or rule.detail is Detail.FULL):
            raise ConfigError("Project settings and full detail are for Jira only")


async def _check_jira_account(
    data: DestinationInput, config: dict, secret: str | None, stored: dict | None, outbound: Outbound
) -> None:
    """Refused now, rather than when the first finding needs an issue."""
    try:
        token = secret or secret_of(stored or {})
    except UnreadableSecretError as exc:
        raise ConfigError("The stored token can't be read: enter it again") from exc
    try:
        rules = [rule.jira for rule in data.rules if rule.jira and rule.events]
        found = await problems(client_for(config, token or "", outbound), rules)
    except JiraError as exc:
        raise ConfigError(f"Jira could not be checked: {exc.result.code}") from exc
    if found:
        raise ConfigError("; ".join(found))


async def _fields(db: Any, data: DestinationInput, stored: dict | None, outbound: Outbound) -> dict[str, Any]:
    """What a create or a change stores. Raises before anything is written."""
    secret = data.secret.get_secret_value() if data.secret else None
    await _check_rules(db, data.kind, data.rules)
    config = await prepare(data.kind, data.config, secret, stored, outbound=outbound, enabled=data.enabled)
    if data.kind is DestinationKind.JIRA and data.enabled:  # switching off needs no Jira
        await _check_jira_account(data, config, secret, stored, outbound)
    fields: dict[str, Any] = {
        "name": data.name,
        "kind": data.kind.value,
        "enabled": data.enabled,
        "config": config,
        "rules": [rule.model_dump(mode="json") for rule in data.rules],
        "updated_at": datetime.now(UTC).isoformat(),
    }
    if secret is not None:
        fields["secret"] = seal(secret)
    elif data.kind is DestinationKind.EMAIL and not config["username"]:
        fields["secret"] = None  # no login any more: a kept password would be refused without TLS
    return fields


async def list_destinations(db: Any) -> list[Destination]:
    docs = await db.notify_destinations.find({}, {"_id": 0}).to_list(MAX_DESTINATIONS)
    return [_view(doc) for doc in docs]


async def get(db: Any, destination_id: str) -> Destination | None:
    doc = await db.notify_destinations.find_one({"id": destination_id}, {"_id": 0})
    return _view(doc) if doc else None


async def create(db: Any, data: DestinationInput, *, outbound: Outbound, actor: str = "") -> Destination:
    if await db.notify_destinations.count_documents({}) >= MAX_DESTINATIONS:
        raise ConfigError(f"At most {MAX_DESTINATIONS} destinations")
    fields = await _fields(db, data, None, outbound)
    doc = {
        "secret": None,
        **fields,
        "id": str(uuid.uuid4()),
        "enabled_at": fields["updated_at"] if data.enabled else None,
        "state": "ok",
        "last_error": None,
        "last_success_at": None,
        "created_by": actor,
        "created_at": fields["updated_at"],
    }
    await db.notify_destinations.insert_one(doc)  # the scoped handle adds tenant_id
    await record_audit(action="notify.destination.created", target_type="notify_destination",
                       target_id=doc["id"], diff={"after": _audited(doc)})  # fmt: skip
    return _view(doc)


def _instance(config: dict[str, Any]) -> tuple[str, str]:
    return config["flavour"], config["api_base"].rstrip("/").lower()


async def update(db: Any, destination_id: str, data: DestinationInput, *, outbound: Outbound) -> Destination:
    stored = await db.notify_destinations.find_one({"id": destination_id}, {"_id": 0})
    if not stored:
        raise DestinationNotFound(destination_id)
    if stored["kind"] != data.kind.value:
        raise ConfigError("The kind of a destination can't change")
    fields = await _fields(db, data, stored, outbound)
    reenabled = data.enabled and not stored["enabled"]
    if reenabled:  # only what happens from now on
        fields["enabled_at"] = fields["updated_at"]
        # Before it can be claimed again: what was left pending while it was off is not sent late.
        await queue.skip_pending(db, destination_id, "destination_disabled")
    if reenabled or "secret" in fields or fields["config"] != stored["config"]:
        fields |= {"state": "ok", "last_error": None}
    if data.kind is DestinationKind.JIRA and _instance(stored["config"]) != _instance(fields["config"]):
        await links.leave_behind(db, destination_id)  # before the new address can be used
    await db.notify_destinations.update_one({"id": destination_id}, {"$set": fields})
    if not data.enabled:
        await queue.skip_pending(db, destination_id, "destination_disabled")
    after = {**stored, **fields}
    await record_audit(action="notify.destination.updated", target_type="notify_destination",
                       target_id=destination_id, diff={"before": _audited(stored), "after": _audited(after)})  # fmt: skip
    return _view(after)


async def delete(db: Any, destination_id: str) -> bool:
    stored = await db.notify_destinations.find_one({"id": destination_id}, {"_id": 0})
    if not stored:
        return False
    await db.notify_destinations.delete_one({"id": destination_id})
    await queue.skip_pending(db, destination_id, "destination_deleted")
    await record_audit(action="notify.destination.deleted", target_type="notify_destination",
                       target_id=destination_id, diff={"before": _audited(stored)})  # fmt: skip
    return True
