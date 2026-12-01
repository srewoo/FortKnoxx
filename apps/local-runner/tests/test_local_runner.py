"""Tests for outbound-only LocalRunnerAgent."""

from __future__ import annotations

import json

import httpx
import pytest

from fortknoxx_runner.agent import LocalRunnerAgent, RunnerConfig


@pytest.mark.asyncio
async def test_local_runner_enroll_heartbeat_claim_and_submit():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/runners/enroll":
            assert request.headers.get("authorization") == "Bearer tok-1"
        if request.url.path == "/api/runners/enroll":
            return httpx.Response(200, json={"runner_id": "r-1", "runner_token": "tok-1"})
        if request.url.path == "/api/runners/heartbeat":
            return httpx.Response(200, json={"cancel_job_ids": []})
        if request.url.path == "/api/runners/jobs/claim":
            return httpx.Response(200, json={"job": {"id": "j-1", "scan_id": "s-1"}})
        if request.url.path == "/api/runners/jobs/j-1/result":
            body = json.loads(request.content)
            assert body["data_handling"] == "metadata_only"
            assert body["idempotency_key"] == "j-1-result"
            return httpx.Response(200, json={"job_id": "j-1", "status": "completed"})
        return httpx.Response(404)

    cfg = RunnerConfig(control_plane_url="https://sie.internal", enrollment_token="enroll-123456")
    async with httpx.AsyncClient(base_url="https://sie.internal", transport=httpx.MockTransport(handler)) as client:
        agent = LocalRunnerAgent(cfg, http_client=client)
        await agent.enroll()
        assert agent.runner_id == "r-1"
        hb = await agent.heartbeat(["j-1"])
        assert hb["cancel_job_ids"] == []
        job = await agent.claim_job()
        assert job["id"] == "j-1"
        res = await agent.submit_result(
            job_id="j-1",
            scan_id="s-1",
            status="completed",
            findings=[],
            scanner_runs=[{"name": "Semgrep", "status": "completed"}],
        )
        assert res["status"] == "completed"
