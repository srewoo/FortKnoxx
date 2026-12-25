"""Shapes shared by the notification service, its senders and its API (ADR-031)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EventName(StrEnum):
    GATE_FAILED = "gate.failed"
    FINDING_NEW_HIGH = "finding.new_high"
    SCAN_INCOMPLETE = "scan.incomplete"
    RISK_EXPIRING = "risk.expiring"
    DISMISSAL_REVIEW = "dismissal.review_requested"
    DISMISSAL_DECIDED = "dismissal.decided"
    APPROVAL_REQUESTED = "approval.requested"  # unused: approvals are granted directly, never requested
    APPROVAL_GRANTED = "approval.granted"
    APPROVAL_REVOKED = "approval.revoked"


class DestinationKind(StrEnum):
    SLACK = "slack"
    TEAMS = "teams"
    EMAIL = "email"
    WEBHOOK = "webhook"
    JIRA = "jira"


class Detail(StrEnum):
    COUNTS = "counts"
    TITLES = "titles"
    FULL = "full"  # Jira only: adds descriptions of static findings


_LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,255}")
_OWN_FIELDS = frozenset({"project", "issuetype", "summary", "description", "labels"})

ScanKind = Literal["repository", "pull_request", "live", "agent", "runner"]
Severity = Literal["critical", "high", "medium", "low"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class JiraRule(Strict):
    project_key: str = Field(pattern=r"^[A-Z][A-Z0-9_]+$", max_length=40)
    issue_type: str = Field(default="Task", min_length=1, max_length=60)
    group_by: Literal["finding", "package"] = "finding"
    # Labels are written into JQL later, so nothing that could end a quoted string.
    labels: list[str] = Field(default_factory=list, max_length=10)
    extra_fields: dict[str, Any] = Field(default_factory=dict)
    max_new_per_scan: int = Field(default=20, ge=0, le=100)

    @field_validator("labels")
    @classmethod
    def _plain_labels(cls, labels: list[str]) -> list[str]:
        if bad := [label for label in labels if not _LABEL.fullmatch(label)]:
            raise ValueError(f"A label may hold letters, digits and _ . : - only, not {bad[0]!r}")
        return labels

    @field_validator("extra_fields")
    @classmethod
    def _own_fields_stay(cls, fields: dict[str, Any]) -> dict[str, Any]:
        if taken := sorted(_OWN_FIELDS & {name.lower() for name in fields}):
            raise ValueError(f"FortKnoxx sets these fields itself: {', '.join(taken)}")
        return fields


class Rule(Strict):
    repo_id: str | None = None  # None: every repository without a rule of its own
    events: list[EventName] = Field(default_factory=list)  # empty: muted
    min_severity: Severity = "high"
    include_pull_requests: bool = False
    detail: Detail | None = None  # None: titles for chat, mail and webhooks; full for Jira
    jira: JiraRule | None = None


class GateSummary(Strict):
    passed: bool
    breach_count: int = 0
    reason_codes: list[str] = Field(default_factory=list)


class Counts(Strict):
    critical: int = 0
    high: int = 0
    held_for_review: int = 0
    not_run_scanners: list[str] = Field(default_factory=list)
    inconclusive_checks: int = 0
    over_ticket_cap: int = 0  # findings that got no issue: over a Jira rule's per-scan limit


class FindingLine(Strict):
    severity: str
    title: str = ""
    location: str = ""
    rule: str = ""
    description: str = ""
    remediation: str = ""


class Notification(Strict):
    """One message, independent of the channel, already cut and masked."""

    delivery_id: str
    events: list[EventName]
    repository: str
    scan_id: str | None = None
    scan_kind: ScanKind = "repository"
    status: str = ""
    gate: GateSummary | None = None
    counts: Counts = Field(default_factory=Counts)
    findings: list[FindingLine] = Field(default_factory=list, max_length=10)
    more_count: int = 0
    link: str | None = None
    test: bool = False  # the "Send test" button: no scan is behind it


class Event(Strict):
    """Something worth telling. ``findings`` are stored finding documents; they are
    cut down and masked before anything is kept or sent."""

    name: EventName
    # What happened, once: "scan:<id>", "dismissal:<id>". Events sharing it are one
    # message on chat and mail, so give them all in one emit_many call.
    source: str = Field(min_length=3, max_length=200)
    repo_id: str
    repository: str = ""  # looked up when empty
    scan_id: str | None = None
    scan_kind: ScanKind = "repository"
    status: str = ""
    gate: GateSummary | None = None
    counts: Counts | None = None  # None: counted from ``findings``
    findings: list[dict[str, Any]] = Field(default_factory=list)
    # When it happened; a destination switched on later is not told. None: just now.
    occurred_at: str | None = None


class Destination(BaseModel):
    """A stored destination. The secret is never part of it."""

    model_config = ConfigDict(extra="ignore")

    id: str
    tenant_id: str
    name: str
    kind: DestinationKind
    enabled: bool = True
    enabled_at: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)
    rules: list[Rule] = Field(default_factory=list)
    state: Literal["ok", "broken"] = "ok"
    last_error: dict[str, Any] | None = None
    last_success_at: str | None = None
    has_secret: bool = False
    created_by: str = ""
    created_at: str = ""
    updated_at: str = ""


class Delivery(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    tenant_id: str
    destination_id: str
    repo_id: str | None = None
    scan_id: str | None = None
    op: Literal["message", "jira_upsert", "jira_comment"] = "message"
    events: list[str] = Field(default_factory=list)
    dedupe_key: str
    payload: dict[str, Any] = Field(default_factory=dict)
    state: str = "pending"
    attempts: int = 0
    created_at: str = ""


@dataclass(frozen=True)
class SendResult:
    """``code`` is a fixed word of ours, never text taken from the other side."""

    outcome: Literal["delivered", "retry", "dead", "broken", "skipped"]  # skipped: not to be sent
    code: str = ""
    http_status: int | None = None
    retry_after_s: float | None = None


class Sender(Protocol):
    """One per destination kind, in ``services.notify.senders``."""

    async def send(self, delivery: Delivery, destination: Destination, secret: str | None) -> SendResult: ...
