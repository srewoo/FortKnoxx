"""HTTP surface: run or stop an allowlisted profile's job, or inspect an image.

Every request is authenticated, every decision is audit-logged, and no
request field reaches a Docker flag.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import re

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from .config import Settings
from .policy import PolicyError, build_run_argv, container_name, job_mount, resolve_job_dir
from .runner import DockerRunner, RunResult
from .stop import Jobs, add_stop_route

audit = logging.getLogger("fortknoxx_broker.audit")

IMAGE_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,200}(:[A-Za-z0-9._-]{1,128})?(@sha256:[0-9a-f]{64})?$")


class RunRequest(BaseModel):
    profile: str = Field(max_length=32)
    job_id: str = Field(max_length=64)
    args: list[str] = Field(min_length=1, max_length=32)
    timeout_s: int = Field(default=1800, ge=1, le=6 * 3600)

    model_config = {"extra": "forbid"}


class InspectRequest(BaseModel):
    image: str = Field(max_length=300)

    model_config = {"extra": "forbid"}


def _caller_id(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:12]


def create_app(settings: Settings, runner: DockerRunner | None = None) -> FastAPI:
    runner = runner or DockerRunner(settings.docker_bin)
    slots = asyncio.Semaphore(settings.max_concurrent)
    own = {n: asyncio.Semaphore(p.own_slots) for n, p in settings.profiles.items() if p.own_slots}
    jobs = Jobs()
    app = FastAPI(title="FortKnoxx scanner broker", docs_url=None, redoc_url=None, openapi_url=None)

    def authenticate(request: Request) -> str:
        scheme, _, value = request.headers.get("authorization", "").partition(" ")
        token = value.strip()
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
        digest = hashlib.sha256(token.encode()).hexdigest()
        ok = False
        for expected in settings.token_hashes:  # no early exit
            ok |= hmac.compare_digest(digest, expected)
        if not ok:
            raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
        return _caller_id(token)

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"ok": True}

    @app.get("/v1/status")
    async def status(caller: str = Depends(authenticate)) -> dict:
        return {
            "docker": await runner.available(),
            "require_digest": settings.require_digest,
            "require_confined_network": settings.require_confined_network,
            "profiles": {n: {"image": p.image, "pinned": p.pinned} for n, p in settings.profiles.items()},
        }

    @app.post("/v1/run")
    async def run(body: RunRequest, caller: str = Depends(authenticate)) -> dict:
        record = {"caller": caller, "profile": body.profile, "job_id": body.job_id, "args": len(body.args)}
        profile = settings.profiles.get(body.profile)
        try:
            if profile is None:
                raise PolicyError(f"unknown profile {body.profile!r}")
            resolve_job_dir(settings.scan_work_root, body.job_id)
            argv = build_run_argv(
                profile,
                job_id=body.job_id,
                mount=job_mount(
                    profile, body.job_id, volume=settings.scan_work_volume, host_root=settings.scan_work_host_root
                ),
                args=body.args,
                require_digest=settings.require_digest,
                require_confined_network=settings.require_confined_network,
            )
        except PolicyError as exc:
            audit.warning("broker.run denied", extra={"audit": {**record, "decision": "deny", "reason": str(exc)}})
            raise HTTPException(403, str(exc)) from exc

        timeout = min(body.timeout_s, profile.max_timeout_s)
        queue = own.get(profile.name, slots)
        try:
            await asyncio.wait_for(queue.acquire(), timeout=settings.queue_wait_s)
        except TimeoutError as exc:
            audit.warning("broker.run busy", extra={"audit": {**record, "decision": "busy"}})
            raise HTTPException(503, "broker busy", headers={"Retry-After": "30"}) from exc
        name = container_name(profile, body.job_id)
        try:
            if jobs.is_stopped(name):  # stopped while it waited for a slot
                result = RunResult(None, False, "", "", 0.0)
            else:
                audit.info("broker.run allow", extra={"audit": {**record, "decision": "allow", "image": profile.image}})
                jobs.started(name)
                result = await runner.run(argv, name=name, timeout_s=timeout)
        finally:
            jobs.finished(name)
            queue.release()
        audit.info(
            "broker.run done",
            extra={"audit": {**record, "returncode": result.returncode, "timed_out": result.timed_out,
                             "duration_s": round(result.duration_s, 1)}},
        )
        return {
            "returncode": result.returncode,
            "timed_out": result.timed_out,
            "stdout_tail": result.stdout_tail,
            "stderr_tail": result.stderr_tail,
            "stopped": jobs.is_stopped(name),
        }

    @app.post("/v1/inspect-image")
    async def inspect_image(body: InspectRequest, caller: str = Depends(authenticate)) -> dict:
        if not IMAGE_REF_RE.match(body.image):
            raise HTTPException(400, "invalid image reference")
        audit.info("broker.inspect", extra={"audit": {"caller": caller, "image": body.image}})
        data = await runner.inspect_image(body.image)
        if data is None:
            raise HTTPException(404, "image not present on the scanner host")
        return data

    add_stop_route(app, settings, runner, jobs, authenticate)
    return app
