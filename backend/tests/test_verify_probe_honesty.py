"""A re-probe that could not look, or cannot decide, is not checked: neither confirmed nor failed."""

from __future__ import annotations

import socket

import httpx
import pytest

from services.verify_sandbox import execute_non_destructive_verification
from tests.api.memdb import MemDB


def _boom(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("refused")


def _ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="hello")


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )


async def _verify(category: str, handler, url: str = "https://staging.example.com") -> dict:
    db = MemDB()
    db.vulnerabilities.docs.append({"id": "f", "scan_id": "s", "category": category, "file_path": url})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        (result,) = await execute_non_destructive_verification(
            db, scan_id="s", finding_ids=["f"], http_client=client
        )
    assert db.vulnerabilities.docs[0]["validation_status"] == result["validation_status"]
    return result


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("category", "handler", "url"),
    [
        ("sql-injection", _ok, "https://staging.example.com"),  # there is no probe for it
        ("cors-reflection", _boom, "https://staging.example.com"),
        ("unauthenticated-endpoint", _boom, "https://staging.example.com"),
        ("unauthenticated-endpoint", _ok, "src/app.py"),
    ],
)
async def test_what_was_not_decided_is_not_verifiable(category, handler, url):
    result = await _verify(category, handler, url)
    assert result["validation_status"] == "not_verifiable" and result["evidence"]


@pytest.mark.asyncio
async def test_a_probe_that_ran_still_decides():
    assert (await _verify("unauthenticated-endpoint", _ok))["validation_status"] == "confirmed"
    refused = await _verify("unauthenticated-endpoint", lambda r: httpx.Response(401))
    assert refused["validation_status"] == "validation_failed"


@pytest.mark.asyncio
async def test_an_unexpected_probe_error_does_not_abort_the_other_findings():
    def crash(request: httpx.Request) -> httpx.Response:
        if "bad" in str(request.url):
            raise ValueError("parser blew up")
        return httpx.Response(200, text="hello")

    db = MemDB()
    for fid, url in (("a", "https://bad.example.com"), ("b", "https://staging.example.com")):
        db.vulnerabilities.docs.append(
            {"id": fid, "scan_id": "s", "category": "unauthenticated-endpoint", "file_path": url}
        )
    async with httpx.AsyncClient(transport=httpx.MockTransport(crash)) as client:
        results = await execute_non_destructive_verification(
            db, scan_id="s", finding_ids=["a", "b"], http_client=client
        )
    assert [r["validation_status"] for r in results] == ["not_verifiable", "confirmed"]
