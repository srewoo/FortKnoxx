"""Client for apps/scanner-broker, the only component allowed to start containers.

In the compose deployment the backend has no Docker socket and no Docker
CLI. Container-based scanners (ZAP today) write their inputs into a job
directory under the shared scan-work volume and ask the broker to run an
allowlisted profile against it.

Configuration:
  FORTKNOXX_SCANNER_BROKER_URL    e.g. http://scanner-broker:8090
  FORTKNOXX_SCANNER_BROKER_TOKEN  bearer token (its sha256 is in BROKER_TOKEN_HASHES)
  FORTKNOXX_SCAN_WORK_DIR         the shared volume as the backend sees it
"""

from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

import httpx

logger = logging.getLogger(__name__)


class BrokerError(RuntimeError):
    """The broker refused or failed the request."""


@dataclass(frozen=True)
class BrokerRunResult:
    returncode: int | None
    timed_out: bool
    stdout_tail: str
    stderr_tail: str
    stopped: bool = False


class ScannerBrokerClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        scan_work_dir: Path,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.scan_work_dir = scan_work_dir
        self._transport = transport

    def _client(self, timeout: float) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            headers={"Authorization": f"Bearer {self._token}"},
            timeout=timeout,
            transport=self._transport,
        )

    def new_job_dir(self, prefix: str) -> Path:
        """A fresh job directory directly under the shared root, as the broker requires."""
        self.scan_work_dir.mkdir(parents=True, exist_ok=True)
        job = self.scan_work_dir / f"{prefix}-{secrets.token_hex(8)}"
        job.mkdir(mode=0o770)
        return job

    def job_id_for(self, job_dir: Path) -> str:
        if job_dir.resolve().parent != self.scan_work_dir.resolve():
            raise BrokerError(f"{job_dir} is not directly under {self.scan_work_dir}")
        return job_dir.name

    async def available(self) -> bool:
        try:
            async with self._client(10) as c:
                r = await c.get("/v1/status")
            return r.status_code == 200 and bool(r.json().get("docker"))
        except (httpx.HTTPError, ValueError):
            return False

    async def run(self, profile: str, job_dir: Path, args: list[str], *, timeout_s: int) -> BrokerRunResult:
        body = {"profile": profile, "job_id": self.job_id_for(job_dir), "args": args, "timeout_s": timeout_s}
        try:
            # The broker enforces the real timeout; leave room for it to kill the container.
            async with self._client(timeout_s + 120) as c:
                r = await c.post("/v1/run", json=body)
        except httpx.HTTPError as exc:
            raise BrokerError(f"broker unreachable: {exc.__class__.__name__}") from exc
        if r.status_code != 200:
            raise BrokerError(f"broker refused {profile!r} run: HTTP {r.status_code} {r.text[:200]}")
        data = r.json()
        return BrokerRunResult(
            returncode=data.get("returncode"),
            timed_out=bool(data.get("timed_out")),
            stdout_tail=data.get("stdout_tail", ""),
            stderr_tail=data.get("stderr_tail", ""),
            stopped=bool(data.get("stopped")),
        )

    async def stop(self, profile: str, job_dir: Path) -> None:
        """Kill the job's container. Raises unless the broker says nothing is left running."""
        body = {"profile": profile, "job_id": self.job_id_for(job_dir)}
        try:
            async with self._client(60) as c:
                r = await c.post("/v1/stop", json=body)
        except httpx.HTTPError as exc:
            raise BrokerError(f"broker unreachable: {exc.__class__.__name__}") from exc
        if r.status_code != 200:
            raise BrokerError(f"broker refused to stop {profile!r}: HTTP {r.status_code} {r.text[:200]}")
        if not r.json().get("stopped"):
            raise BrokerError(f"the {profile!r} container is still running")

    async def inspect_image(self, image: str) -> dict | None:
        try:
            async with self._client(60) as c:
                r = await c.post("/v1/inspect-image", json={"image": image})
        except httpx.HTTPError:
            return None
        return r.json() if r.status_code == 200 else None


def broker_from_env(env: dict[str, str] | None = None) -> ScannerBrokerClient | None:
    e = os.environ if env is None else env
    url = (e.get("FORTKNOXX_SCANNER_BROKER_URL") or "").strip()
    if not url:
        return None
    token = (e.get("FORTKNOXX_SCANNER_BROKER_TOKEN") or "").strip()
    if not token:
        raise BrokerError("FORTKNOXX_SCANNER_BROKER_URL is set but FORTKNOXX_SCANNER_BROKER_TOKEN is empty")
    return ScannerBrokerClient(url, token, Path(e.get("FORTKNOXX_SCAN_WORK_DIR", "/scan_work")))
