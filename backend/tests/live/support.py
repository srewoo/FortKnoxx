"""In-process target and database for live-scan tests. Nothing leaves the process and no tool is launched."""

from __future__ import annotations

import asyncio
import json
import socket
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from engines.api_testing.egress import EgressPolicy
from engines.api_testing.http import build_client
from services.dast_orchestrator import run_dast_scan
from tests.api.memdb import MemDB

TARGET = "https://app.example.com"


def public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )


def no_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    """A test must never start Nuclei, ZAP or Schemathesis for real."""

    async def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"a test tried to start a process: {args[:1]}")

    def refuse_run(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"a test tried to start a process: {args[:1]}")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", refuse)
    # Tools are started through the launcher, which resolves the program before asyncio is reached.
    monkeypatch.setattr("utils.scanner_proc.create_subprocess_exec", refuse)
    monkeypatch.setattr("utils.scanner_proc.run", refuse_run)


def site(request: httpx.Request) -> httpx.Response:
    """A small working application: a linked page, so there is something to look at."""
    if request.url.path == "/":
        return httpx.Response(200, headers={"content-type": "text/html"}, text='<a href="/about">About</a>')
    if request.url.path == "/about":
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>about</p>")
    if request.url.path == "/graphql" and request.method == "POST":
        return httpx.Response(404, text=json.dumps({"detail": "no"}))
    return httpx.Response(404)


def database(environment: str = "staging") -> MemDB:
    db = MemDB()
    # Control of the target is proven, so the tools may do what the scan options ask (ADR-021).
    proof = {"host": "app.example.com", "verified_at": datetime.now(UTC).isoformat()}
    db.repositories.docs.append({"id": "r1", "target_environment": environment, "target_verification": proof})
    db.scans.docs.append({"id": "s1", "repo_id": "r1", "status": "queued"})
    return db


def _own(options: dict[str, Any]) -> dict[str, Any]:
    """A scan keeps each user's login state on its configuration, so tests must not share one."""
    return {k: dict(v) if isinstance(v, dict) else v for k, v in options.items()}


async def scan(db: MemDB, handler=site, **options: Any) -> dict[str, Any]:
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        return await run_dast_scan(
            db, scan_id="s1", repo_id="r1", target_url=TARGET, http_client=client, **_own(options)
        )


async def guarded_scan(db: MemDB, handler=site, **options: Any) -> dict[str, Any]:
    """As ``scan``, through the egress-guarded client the product uses, so the kill switch is real."""
    policy = EgressPolicy(
        scan_id="s1",
        allowed_hosts={"app.example.com"},
        rate_per_s=10_000,
        burst=10_000,
        resolver=lambda host, port: ["93.184.216.34"],
    )
    async with build_client(policy, inner=httpx.MockTransport(handler)) as client:
        return await run_dast_scan(
            db, scan_id="s1", repo_id="r1", target_url=TARGET, http_client=client, **_own(options)
        )


def stored(db: MemDB) -> dict[str, Any]:
    return db.scans.docs[0]


def runs(db: MemDB) -> dict[str, dict[str, Any]]:
    ledger = stored(db)["coverage_ledger"]
    return {r["name"]: r for r in ledger["scanners_executed"] + ledger["scanners_failed_or_skipped"]}
