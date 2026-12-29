"""What a crawl saw, read from a file the container wrote: hostile input."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

_MAX_FILE = 20 * 1024 * 1024
_MAX_REQUESTS = 5000


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CrawlRequest(_Strict):
    kind: Literal["request"]
    identity: str = Field(max_length=16)
    method: Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
    path: str = Field(pattern=r"^/[^\x00-\x20]*$", max_length=512)
    query_names: list[str] = Field(max_length=50)
    header_names: list[str] = Field(max_length=50)
    body_type: str = Field(max_length=128)
    body_fields: dict[str, str] = Field(max_length=50)
    trigger: Literal["load", "click"]
    held: Literal["write", "side_effect_name"] | None
    status: int | None = Field(ge=100, le=599)
    page: str = Field(max_length=512)


class IdentityReport(_Strict):
    name: str = Field(max_length=16)
    loaded: bool
    stopped_by: str | None = Field(max_length=32)
    pages: int = Field(ge=0)
    routes: int = Field(ge=0)
    ui_signed_in: Literal["yes", "no", "unknown"]
    reason: str | None = Field(max_length=64)
    code_period: int | None = Field(default=None, ge=0)


class Address(_Strict):
    path: str = Field(pattern=r"^/[^\x00-\x20]*$", max_length=512)
    hash_path: str | None = Field(max_length=512)
    params: list[str] = Field(max_length=20)


class CrawlDone(_Strict):
    kind: Literal["done"]
    sandboxed: bool
    failure: str | None = Field(max_length=64)
    identities: list[IdentityReport] = Field(max_length=4)
    addresses: list[Address] = Field(default_factory=list, max_length=200)
    blocked_hosts: dict[str, int] = Field(max_length=50)
    unrouted_blocked: int = Field(ge=0)


def read_text(path: Path) -> str:
    """Empty when there is no plain file of a believable size: a link could name a backend file."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return ""
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_FILE:
            return ""
        return handle.read(_MAX_FILE).decode("utf-8", "replace")


def read_events(job_dir: Path, identities: set[str]) -> tuple[list[CrawlRequest], CrawlDone | None, int]:
    """``(requests, the summary if it was reached, lines refused)``."""
    requests: list[CrawlRequest] = []
    done, rejected = None, 0
    for line in read_text(job_dir / "events.jsonl").splitlines():
        try:
            if '"kind": "done"' in line[:20] or '"kind":"done"' in line[:20]:
                done = CrawlDone.model_validate_json(line)
                continue
            event = CrawlRequest.model_validate_json(line)
        except ValidationError:
            rejected += 1
            continue
        if event.identity in identities and len(requests) < _MAX_REQUESTS:
            requests.append(event)
        else:
            rejected += 1
    return requests, done, rejected
