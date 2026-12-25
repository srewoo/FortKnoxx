"""Stopping a scan: only containers the broker names, by a known caller, even before they start."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from fortknoxx_broker.app import create_app
from fortknoxx_broker.runner import RunResult
from test_broker import JOB, auth, make_settings, run_body

NAME = f"fkx-zap-{JOB}"


def _run(coroutine):
    """Bounded: a stop that stops nothing must fail the test, not hang it."""
    return asyncio.run(asyncio.wait_for(coroutine, 10))


class HangingRunner:
    def __init__(self, *, killable: bool = True) -> None:
        self.killable = killable
        self.ran: list[str] = []
        self.killed: list[str] = []
        self.started = asyncio.Event()
        self._gone = asyncio.Event()

    async def run(self, argv, *, name, timeout_s):
        self.ran.append(name)
        self.started.set()
        await self._gone.wait()
        return RunResult(137, False, "", "", 1.0)

    async def kill(self, name):
        self.killed.append(name)
        if self.killable:
            self._gone.set()

    def finish(self):
        self._gone.set()


def _client(tmp_path, runner, **settings):
    (tmp_path / JOB).mkdir(exist_ok=True)
    app = create_app(make_settings(tmp_path, **settings), runner=runner)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://broker")


def _stop(client, **body):
    return client.post("/v1/stop", json={"profile": "zap", "job_id": JOB, **body}, headers=auth())


def test_stop_kills_the_running_container(tmp_path):
    async def go():
        runner = HangingRunner()
        async with _client(tmp_path, runner) as client:
            running = asyncio.create_task(client.post("/v1/run", json=run_body(), headers=auth()))
            await runner.started.wait()
            stopped = await _stop(client)
            done = await running
        assert stopped.json() == {"stopped": True, "was_running": True}
        assert runner.killed == [NAME] and done.json()["stopped"] is True

    _run(go())


def test_a_job_stopped_before_it_starts_is_never_started(tmp_path):
    async def go():
        runner = HangingRunner()
        async with _client(tmp_path, runner) as client:
            assert (await _stop(client)).json() == {"stopped": True, "was_running": False}
            done = await client.post("/v1/run", json=run_body(), headers=auth())
        assert done.json()["stopped"] is True and runner.ran == []

    _run(go())


def test_a_container_that_will_not_die_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr("fortknoxx_broker.stop.WAIT_S", 0.01)

    async def go():
        runner = HangingRunner(killable=False)
        async with _client(tmp_path, runner) as client:
            running = asyncio.create_task(client.post("/v1/run", json=run_body(), headers=auth()))
            await runner.started.wait()
            stopped = await _stop(client)
            runner.finish()
            await running
        assert stopped.json() == {"stopped": False, "was_running": True}
        assert len(runner.killed) > 1, "retried: the container may not exist yet when first asked"

    _run(go())


@pytest.mark.parametrize(("body", "status"), [
    ({"profile": "alpine"}, 403), ({"job_id": "../../x"}, 403), ({"job_id": "a b c d e f"}, 403),
    ({"name": "postgres"}, 422),
])  # fmt: skip
def test_stop_names_only_broker_containers(tmp_path, body, status):
    async def go():
        runner = HangingRunner()
        async with _client(tmp_path, runner) as client:
            assert (await _stop(client, **body)).status_code == status
        assert runner.killed == []

    _run(go())


def test_stop_needs_a_token(tmp_path):
    async def go():
        runner = HangingRunner()
        async with _client(tmp_path, runner) as client:
            answer = await client.post("/v1/stop", json={"profile": "zap", "job_id": JOB})
        assert answer.status_code == 401 and runner.killed == []

    _run(go())
