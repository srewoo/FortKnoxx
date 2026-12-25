"""What the notification and ticket routes take and return (ADR-031)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from services.notify.models import DestinationKind, Rule


class DestinationOut(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    kind: DestinationKind
    enabled: bool
    enabled_at: str | None
    config: dict[str, Any]
    rules: list[Rule]
    state: Literal["ok", "broken"]
    last_error: dict[str, Any] | None
    last_success_at: str | None
    has_secret: bool
    created_by: str
    created_at: str
    updated_at: str


class DestinationRow(DestinationOut):
    dead_count: int


class ListMeta(BaseModel):
    worker_running: bool
    public_url_set: bool
    events_available: list[str]


class DestinationList(BaseModel):
    data: list[DestinationRow]
    meta: ListMeta


class ProbeOut(BaseModel):
    ok: bool
    code: str
    http_status: int | None
    problems: list[str]


class DeliveryOut(BaseModel):
    id: str
    destination_id: str
    repo_id: str | None
    scan_id: str | None
    op: str
    events: list[str]
    state: str
    attempts: int
    last_error: dict[str, Any] | None
    skipped_reason: str | None
    created_at: str
    delivered_at: str | None
    next_attempt_at: float | None  # unix seconds; meaningful while pending


class CursorMeta(BaseModel):
    next_cursor: str | None


class DeliveryList(BaseModel):
    data: list[DeliveryOut]
    meta: CursorMeta


class SkippedCount(BaseModel):
    reason: str
    count: int


class ScanNotifications(BaseModel):
    accepted: int
    pending: int
    dead: int
    skipped: list[SkippedCount]
    processed_at: str | None
    error: str | None


class TicketOut(BaseModel):
    link_id: str
    destination_id: str
    destination_name: str
    issue_key: str | None
    url: str | None
    state: Literal["creating", "open", "missing", "unlinked", "error"]
    status_name: str | None
    status_category: Literal["new", "indeterminate", "done"] | None
    resolution: str | None
    synced_at: str | None
    sync_error: str | None
    still_detected: bool


class TicketChoice(BaseModel):
    id: str
    name: str
    project_key: str


class TicketMeta(BaseModel):
    can_create: bool
    destinations: list[TicketChoice]
    queued: list[str]


class ScanTickets(BaseModel):
    data: dict[str, list[TicketOut]]
    meta: TicketMeta


class TicketRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    destination_id: str | None = Field(default=None, max_length=64)
