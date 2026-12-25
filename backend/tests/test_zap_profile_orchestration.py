"""The live scan never turns a profile it does not know into an attack, and can stop ZAP."""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest

from services.dast_orchestrator import run_dast_scan
from services.scan_control import request_cancel
from tests.test_dast_orchestrator import _MemCol


class _Zap:
    def __init__(self) -> None:
        self.modes: list[str] = []
        self.stopped = False

    def request_stop(self) -> None:
        self.stopped = True

    async def scan_target(self, target_url, **kw):
        self.modes.append(kw["scan_type"])
        request_cancel("s1")
        return []


async def _run(monkeypatch, profile: str) -> _Zap:
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda h, p, *a, **k: [(2, 1, 6, "", ("93.184.216.34", p))],
    )
    db = SimpleNamespace(
        scans=_MemCol(), vulnerabilities=_MemCol(), webhooks=_MemCol(), repositories=_MemCol()
    )
    db.scans.docs.append({"id": "s1", "repo_id": "r", "status": "queued"})
    zap = _Zap()
    handler = httpx.MockTransport(lambda request: httpx.Response(200, text="ok"))
    async with httpx.AsyncClient(transport=handler) as client:
        await run_dast_scan(
            db, scan_id="s1", repo_id="r", target_url="https://t.example.com", profile=profile,
            zap_scanner=zap, http_client=client,
        )  # fmt: skip
    return zap


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["Safe", "read-only", ""])
async def test_an_unknown_profile_never_reaches_zap(monkeypatch, profile):
    assert (await _run(monkeypatch, profile)).modes == []


@pytest.mark.asyncio
async def test_cancelling_the_scan_reaches_the_running_zap(monkeypatch):
    zap = await _run(monkeypatch, "safe")
    assert zap.modes == ["baseline"] and zap.stopped
