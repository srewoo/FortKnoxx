"""Tests for signed webhooks, DefectDojo, and Dependency-Track integrations."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from integrations.defectdojo import DefectDojoClient
from integrations.dependency_track import DependencyTrackClient
from services.webhooks import dispatch_webhook_event, sign_payload
from tests.api.memdb import MemDB


@pytest.mark.asyncio
async def test_webhook_dispatch_signs_payload_and_skips_unsubscribed(monkeypatch):
    # hooks.example.com does not exist; the address check has its own tests.
    monkeypatch.setattr("services.webhooks.validate_target_url", lambda url, **_: url)
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    hooks = [
        {"id": "h1", "url": "https://hooks.example.com/1", "events": ["scan.completed"], "secret": "s3cr3t", "status": "active"},
        {"id": "h2", "url": "https://hooks.example.com/2", "events": ["scan.failed"], "secret": "other", "status": "active"},
    ]
    cursor = SimpleNamespace(to_list=AsyncMock(return_value=hooks))
    db = SimpleNamespace(webhooks=SimpleNamespace(find=lambda *a, **kw: cursor))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        count = await dispatch_webhook_event(db, "scan.completed", {"scan_id": "s-1"}, http_client=client)

    assert count == 1
    assert len(captured) == 1
    sig = captured[0].headers["X-FortKnoxx-Signature-256"]
    assert sig == sign_payload("s3cr3t", captured[0].content)


@pytest.mark.asyncio
async def test_defectdojo_import_scan():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, json={"test": 42})

    dd = DefectDojoClient("https://dd.example.com", "dd-tok")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await dd.import_scan(
            engagement_id=7,
            scan_type="SARIF",
            report_payload={"runs": []},
            http_client=client,
        )
    assert res == {"test": 42}
    assert seen[0].headers["Authorization"] == "Token dd-tok"


@pytest.mark.asyncio
async def test_dependency_track_upload_sbom():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"token": "dt-job-1"})

    dt = DependencyTrackClient("https://dt.example.com", "dt-key")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await dt.upload_sbom(
            project_name="fortknoxx",
            project_version="1.1.0",
            bom_payload={"bomFormat": "CycloneDX"},
            http_client=client,
        )
    assert res == {"token": "dt-job-1"}
    body = json.loads(seen[0].content)
    assert body["projectName"] == "fortknoxx"
    assert seen[0].headers["X-Api-Key"] == "dt-key"


@pytest.mark.asyncio
async def test_a_webhook_whose_name_now_points_inside_is_not_called():
    db = MemDB()
    hook = {"id": "h", "status": "active", "events": ["scan.completed"], "url": "http://169.254.169.254/latest"}
    await db.webhooks.insert_one(hook)

    def refuse(request):
        raise AssertionError("must not be called")

    async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as client:
        assert await dispatch_webhook_event(db, "scan.completed", {}, http_client=client) == 0
