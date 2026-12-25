"""What the access stages did not do reaches the stored scan."""

from __future__ import annotations

import socket
from types import SimpleNamespace

import httpx
import pytest

from services.dast_orchestrator import run_dast_scan
from tests.test_dast_orchestrator import _MemCol

LEFT = [{"method": "DELETE", "url": "https://staging.example.com/x/1", "object_id": "1", "reason": "r"}]


@pytest.mark.asyncio
async def test_should_store_partial_status_and_leftovers_of_both_write_stages(monkeypatch):
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )

    async def harvest(url, headers, client):
        return ["/api/Notes", "/api/Notes/{id}"]

    async def probe(self, *args, **kwargs):
        self.test_data_left_at = LEFT
        return []

    async def suite(db, **kwargs):
        summary = {
            "status": "partial",
            "inconclusive": [{"test_id": "FK-BL001", "target": "/api/Notes/{id}", "reason": "r"}],
            "not_run": [],
            "left_out": [{"what": "objects", "count": 2}],
            "test_data_left_at": LEFT,
        }
        return {"status": "partial", "reason": "cut short", "warnings": ["cut short"], "findings": [],
                "summary": summary}  # fmt: skip

    monkeypatch.setattr("services.dast_orchestrator._harvest_templates", harvest)
    monkeypatch.setattr("engines.specialized.write_access_probe.WriteAccessProbe.probe", probe)
    monkeypatch.setattr("engines.api_testing.scan_access.run_access_suite", suite)

    db = SimpleNamespace(
        scans=_MemCol(), vulnerabilities=_MemCol(), webhooks=_MemCol(), repositories=_MemCol()
    )
    db.scans.docs.append({"id": "s1", "repo_id": "r1", "status": "queued"})
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text="home"))
    async with httpx.AsyncClient(transport=transport) as client:
        result = await run_dast_scan(
            db, scan_id="s1", repo_id="r1", target_url="https://staging.example.com",
            auth_config={"bearer_token": "a"}, secondary_auth_config={"bearer_token": "b"},
            enable_write_access=True, enable_access_suite=True, http_client=client,
        )  # fmt: skip

    assert result["status"] == "partial" and db.scans.docs[0]["status"] == "partial"
    ledger = db.scans.docs[0]["coverage_ledger"]
    stages = {e["name"]: e for e in ledger["scanners_failed_or_skipped"]}
    assert stages["WriteAccessProbe"]["status"] == "partial"
    assert stages["WriteAccessProbe"]["test_data_left_at"] == LEFT
    access = stages["AccessSuite"]
    # The live run adds its own plain sentences (data left behind, undecided tests) to the suite's.
    assert access["error"] == "cut short" and "cut short" in access["warnings"]
    assert access["test_data_left_at"] == LEFT and access["inconclusive"] and access["left_out"]
