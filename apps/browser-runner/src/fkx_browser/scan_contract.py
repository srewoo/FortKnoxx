"""The crawl job (version 1). The backend keeps an equal copy; a test holds them so.

What the runner writes is ``events.jsonl``: one ``request`` line per request a
page made, and a last ``done`` line.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .contract import Cookie, LoginJob, Pin


class CrawlIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Literal["anonymous", "primary", "secondary", "admin"]
    headers: dict[str, str] = Field(default_factory=dict, max_length=20)
    cookies: list[Cookie] = Field(default_factory=list, max_length=50)
    login: LoginJob | None = None  # a browser-login user signs in inside this job


class CrawlJob(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    mode: Literal["crawl"] = "crawl"
    pins: list[Pin] = Field(min_length=1, max_length=20)
    target_url: str = Field(max_length=2048)
    identities: list[CrawlIdentity] = Field(min_length=1, max_length=4)
    seeds: list[str] = Field(default_factory=list, max_length=200)  # paths on the target
    changes_state: str = Field(min_length=1, max_length=4096)  # addresses that are never opened
    side_effect_words: str = Field(min_length=1, max_length=4096)  # controls that are never clicked
    exclude_paths: list[str] = Field(default_factory=list, max_length=50)  # prefixes
    click: bool = True
    max_pages: int = Field(default=60, ge=1, le=200)
    max_depth: int = Field(default=5, ge=0, le=10)
    max_clicks: int = Field(default=300, ge=0, le=1000)
    max_requests: int = Field(default=3000, ge=1, le=10_000)
    max_seconds: int = Field(default=600, ge=5, le=1800)
    requests_per_s: float = Field(default=10, gt=0, le=200)
    user_agent_suffix: str = Field(default="", max_length=128)


class Candidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int = Field(ge=0)
    path: str = Field(pattern=r"^/", max_length=512)
    hash_path: str | None = Field(default=None, max_length=512)  # the parameter is in the fragment
    param: str = Field(min_length=1, max_length=128)


class XssJob(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    mode: Literal["xss"] = "xss"
    pins: list[Pin] = Field(min_length=1, max_length=20)
    target_url: str = Field(max_length=2048)
    candidates: list[Candidate] = Field(min_length=1, max_length=60)
    binding: str = Field(pattern=r"^fkx[0-9a-f]{8,32}$")  # the function injected script calls
    variants: list[str] = Field(min_length=1, max_length=10)  # each holds "{call}"
    changes_state: str = Field(min_length=1, max_length=4096)
    side_effect_words: str = Field(min_length=1, max_length=4096)
    exclude_paths: list[str] = Field(default_factory=list, max_length=50)
    max_requests: int = Field(default=3000, ge=1, le=10_000)
    max_seconds: int = Field(default=600, ge=5, le=1800)
    requests_per_s: float = Field(default=10, gt=0, le=200)
    user_agent_suffix: str = Field(default="", max_length=128)
