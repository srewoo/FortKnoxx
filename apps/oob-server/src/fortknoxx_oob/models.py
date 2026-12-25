"""Domain objects and API schemas."""

from __future__ import annotations

from dataclasses import dataclass, field

from pydantic import BaseModel, ConfigDict, Field


@dataclass
class Session:
    id: str
    secret_hash: bytes
    created_at: float
    expires_at: float
    cids: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class Interaction:
    id: str
    cid: str
    ts: float
    expires_at: float
    method: str
    path: str
    remote_addr: str
    headers: dict[str, str]
    body: str
    body_sha256: str
    body_truncated: bool
    via: str  # "path" | "host" | "dns"


class SessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ttl_seconds: int | None = Field(default=None, ge=1)


class SessionResponse(BaseModel):
    session_id: str
    secret: str
    expires_at: float
    warnings: list[str] = Field(default_factory=list)


class PayloadResponse(BaseModel):
    cid: str
    url: str
    hostname: str | None = None


class InteractionOut(BaseModel):
    id: str
    cid: str
    ts: float
    method: str
    path: str
    remote_addr: str
    headers: dict[str, str]
    body: str
    body_sha256: str
    body_truncated: bool
    via: str


class InteractionsResponse(BaseModel):
    interactions: list[InteractionOut]
    dropped: int = 0  # rate-limited callbacks: seen but not recorded
