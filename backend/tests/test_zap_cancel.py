"""Cancelling a scan stops the ZAP container, not only the waiting for it."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from engines.api_testing.scan_support import run_status
from services.scanner_broker import BrokerError, ScannerBrokerClient
from tests.zap_support import Broker, config, scanner

pytestmark = pytest.mark.asyncio


async def test_a_stop_request_stops_the_container(monkeypatch, tmp_path):
    broker = Broker(tmp_path, hang=True)
    zap = scanner(monkeypatch, broker)
    running = asyncio.create_task(zap.scan_with_config(config()))
    await broker.started.wait()
    zap.request_stop()
    assert await asyncio.wait_for(running, 5) == []
    assert len(broker.stopped) == 1
    assert run_status(zap)["status"] == "partial" and "cancel" in run_status(zap)["reason"]


async def test_cancelling_the_task_stops_the_container(monkeypatch, tmp_path):
    broker = Broker(tmp_path, hang=True)
    running = asyncio.create_task(scanner(monkeypatch, broker).scan_with_config(config()))
    await broker.started.wait()
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(running, 5)
    assert len(broker.stopped) == 1
    assert not list(tmp_path.iterdir()), "job directory removed"


async def test_a_stop_before_the_start_runs_nothing(monkeypatch, tmp_path):
    broker = Broker(tmp_path)
    zap = scanner(monkeypatch, broker)
    zap.request_stop()
    assert await zap.scan_with_config(config()) == []
    assert not broker.started.is_set() and run_status(zap)["status"] == "not_run"


async def test_a_container_that_cannot_be_stopped_is_said(monkeypatch, tmp_path):
    class Stubborn(Broker):
        async def stop(self, profile, job_dir):
            raise BrokerError("broker refused the stop: HTTP 404")

    broker = Stubborn(tmp_path, hang=True)
    zap = scanner(monkeypatch, broker)
    running = asyncio.create_task(zap.scan_with_config(config()))
    await broker.started.wait()
    zap.request_stop()
    await asyncio.wait_for(running, 5)
    assert run_status(zap)["status"] == "failed" and "could not be stopped" in run_status(zap)["reason"]


async def test_the_client_asks_the_broker_to_stop_one_job(tmp_path):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.path, json.loads(request.content), request.headers["authorization"]))
        return httpx.Response(200, json={"stopped": len(seen) == 1, "was_running": True})

    client = ScannerBrokerClient("http://b", "tok", tmp_path, transport=httpx.MockTransport(handler))
    job = client.new_job_dir("zap")
    await client.stop("zap", job)
    assert seen[0] == ("/v1/stop", {"profile": "zap", "job_id": job.name}, "Bearer tok")
    with pytest.raises(BrokerError, match="still running"):
        await client.stop("zap", job)


async def test_a_local_docker_run_is_killed_on_stop(monkeypatch):
    """Real subprocess; only ``docker kill`` is stood in for."""
    from scanners.zap import runtime

    killed: list[str] = []

    async def docker_kill(name: str) -> bool:
        killed.append(name)
        return True

    monkeypatch.setattr(runtime, "_docker_kill", docker_kill)
    stop = asyncio.Event()
    running = asyncio.create_task(runtime.run_locally(["sleep", "30"], "fkx-zap-t", 60, stop))
    await asyncio.sleep(0.2)
    stop.set()
    ran = await asyncio.wait_for(running, 10)
    assert ran.stopped and not ran.stop_failed and killed == ["fkx-zap-t"]
