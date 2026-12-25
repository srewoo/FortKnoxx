"""A repository with a live target behind the real app. Nothing leaves the process: DNS and tools are stubbed."""

from __future__ import annotations

import asyncio
import importlib
import socket

import pytest

from auth.models import UserRole
from tests.api.tenancy_support import issue

PUBLIC = "https://app.example.com"
PRIVATE = "http://10.0.0.5:3000"
_DNS = {
    "app.example.com": "93.184.216.34",
    "other.example.com": "93.184.216.35",
    "internal.example.com": "10.0.0.9",
    "localhost": "127.0.0.1",
}


def _resolve(host, port, *_args, **_kwargs):
    address = _DNS.get(host, host)
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port or 0))]


@pytest.fixture(name="wire")
def closed_wire(monkeypatch):
    """Records the scans that would have run; any subprocess is a test failure."""
    ran: list[dict] = []

    async def run(_db, **kwargs):
        ran.append(kwargs)

    async def no_process(*args, **_kwargs):
        raise AssertionError(f"a tool was started: {args[0]}")

    monkeypatch.setattr(socket, "getaddrinfo", _resolve)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", no_process)
    for name in ("api.routes.scans", "api.routes.live_scans", "services.live_jobs"):
        try:
            module = importlib.import_module(name)
        except ImportError:
            continue
        monkeypatch.setattr(module, "run_dast_scan", run, raising=False)
    return ran


def token(db, role: UserRole, **kwargs) -> dict[str, str]:
    repos = ["repo-1", "repo-2"] if role is UserRole.DEVELOPER else []
    return issue(db, "acme", role, repos=repos, **kwargs)


def register(db, url: str = PUBLIC, *, repo: int = 0, **fields) -> dict:
    doc = db.repositories.docs[repo]
    doc.update({"target_url": url, "target_environment": "staging", **fields})
    return doc


def approval(db, actions: list[str]) -> str:
    db.approvals.docs[0]["scope"]["actions"] = actions
    return db.approvals.docs[0]["id"]


def prove(db, host: str = "app.example.com") -> None:
    from datetime import UTC, datetime

    db.repositories.docs[0]["target_verification"] = {
        "token": "fortknoxx-verify-t",
        "host": host,
        "verified_at": datetime.now(UTC).isoformat(),
    }


def audit(db, action: str) -> list[dict]:
    return [d for d in db.audit_log.docs if d["action"] == action]
