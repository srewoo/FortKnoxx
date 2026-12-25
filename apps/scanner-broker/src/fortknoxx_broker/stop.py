"""Stopping a job: ``POST /v1/stop``.

Same discipline as running one: a known caller names a profile and a job id,
and the broker derives the container name, so only its own containers can be
stopped. A job stopped before it starts is remembered and never started.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from .config import Settings
from .policy import PolicyError, container_name, validate_job_id
from .runner import DockerRunner

audit = logging.getLogger("fortknoxx_broker.audit")

WAIT_S = 0.5
ATTEMPTS = 20
_REMEMBERED = 1000


class StopRequest(BaseModel):
    profile: str = Field(max_length=32)
    job_id: str = Field(max_length=64)

    model_config = {"extra": "forbid"}


class Jobs:
    """Which containers are running, and which were told to stop."""

    def __init__(self) -> None:
        self._running: dict[str, asyncio.Event] = {}
        self._stopped: dict[str, None] = {}

    def is_stopped(self, name: str) -> bool:
        return name in self._stopped

    def started(self, name: str) -> None:
        self._running[name] = asyncio.Event()

    def finished(self, name: str) -> None:
        if done := self._running.pop(name, None):
            done.set()

    async def stop(self, name: str, runner: DockerRunner) -> tuple[bool, bool]:
        """``(stopped, was_running)``."""
        self._stopped[name] = None
        while len(self._stopped) > _REMEMBERED:
            del self._stopped[next(iter(self._stopped))]
        done = self._running.get(name)
        if done is None:
            return True, False
        # Retried: `docker run` may not have created the container when first asked.
        for _ in range(ATTEMPTS):
            await runner.kill(name)
            try:
                await asyncio.wait_for(done.wait(), timeout=WAIT_S)
                return True, True
            except TimeoutError:
                continue
        return False, True


def add_stop_route(
    app: FastAPI, settings: Settings, runner: DockerRunner, jobs: Jobs, authenticate: Callable[..., str]
) -> None:
    @app.post("/v1/stop")
    async def stop(body: StopRequest, caller: str = Depends(authenticate)) -> dict:
        record = {"caller": caller, "profile": body.profile, "job_id": body.job_id}
        profile = settings.profiles.get(body.profile)
        try:
            if profile is None:
                raise PolicyError(f"unknown profile {body.profile!r}")
            name = container_name(profile, validate_job_id(body.job_id))
        except PolicyError as exc:
            audit.warning("broker.stop denied", extra={"audit": {**record, "decision": "deny", "reason": str(exc)}})
            raise HTTPException(403, str(exc)) from exc
        stopped, was_running = await jobs.stop(name, runner)
        audit.info("broker.stop", extra={"audit": {**record, "stopped": stopped, "was_running": was_running}})
        return {"stopped": stopped, "was_running": was_running}
