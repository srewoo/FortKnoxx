"""Outbound-only private-network runner agent for FortKnoxx."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import httpx

from .envelope import JobVerificationError, verify_envelope

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RunnerConfig:
    control_plane_url: str
    enrollment_token: str
    runner_name: str = "private-runner-01"
    network_zone: str = "internal"
    data_handling: str = "metadata_only"
    capabilities: tuple[str, ...] = ("repository", "filesystem")
    scanners: tuple[str, ...] = ("semgrep", "trivy", "gitleaks")
    max_concurrent_jobs: int = 2
    # Pin the control-plane job-signing key out of band (recommended). If unset
    # the key returned at enrollment is pinned (trust on first use).
    pinned_public_key: str | None = None


class LocalRunnerAgent:
    """Connects outbound to FortKnoxx control plane; never opens inbound ports."""

    def __init__(self, config: RunnerConfig, *, http_client: httpx.AsyncClient | None = None) -> None:
        self.config = config
        self._client = http_client
        self._owns_client = http_client is None
        self.runner_id: str | None = None
        self.runner_token: str | None = None
        self.job_signing_public_key: str | None = config.pinned_public_key

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(base_url=self.config.control_plane_url.rstrip("/"), timeout=30.0)
        return self._client

    async def aclose(self) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def enroll(self) -> dict[str, Any]:
        client = self._get_client()
        resp = await client.post(
            "/api/runners/enroll",
            json={
                "runner_name": self.config.runner_name,
                "enrollment_token": self.config.enrollment_token,
                "network_zone": self.config.network_zone,
                "capabilities": list(self.config.capabilities),
                "scanners": list(self.config.scanners),
                "max_concurrent_jobs": self.config.max_concurrent_jobs,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        served_key = data.get("job_signing_public_key")
        if self.config.pinned_public_key and served_key and served_key != self.config.pinned_public_key:
            raise JobVerificationError("Control plane signing key does not match the pinned key")
        self.runner_id = data["runner_id"]
        self.runner_token = data["runner_token"]
        self.job_signing_public_key = self.config.pinned_public_key or served_key
        return data

    def _auth(self) -> dict[str, str]:
        if not self.runner_token:
            raise RuntimeError("Runner must enroll before calling the control plane")
        return {"Authorization": f"Bearer {self.runner_token}"}

    async def heartbeat(self, active_job_ids: list[str] | None = None) -> dict[str, Any]:
        if not self.runner_id:
            raise RuntimeError("Runner must enroll before sending heartbeats")
        client = self._get_client()
        resp = await client.post(
            "/api/runners/heartbeat",
            json={"runner_id": self.runner_id, "active_job_ids": active_job_ids or []},
            headers=self._auth(),
        )
        resp.raise_for_status()
        return resp.json()

    async def claim_job(self) -> dict[str, Any] | None:
        """Claim a job and return its verified envelope, or None if idle.

        Raises ``JobVerificationError`` for an unsigned, forged, expired or
        out-of-scope job: the runner must never execute it.
        """
        if not self.runner_id:
            raise RuntimeError("Runner must enroll before claiming jobs")
        if not self.job_signing_public_key:
            raise JobVerificationError("No pinned job-signing key; refusing to claim jobs")
        client = self._get_client()
        resp = await client.post("/api/runners/jobs/claim", json={"runner_id": self.runner_id}, headers=self._auth())
        resp.raise_for_status()
        body = resp.json()
        if not body.get("job"):
            return None
        return verify_envelope(
            body.get("envelope"),
            public_key_b64=self.job_signing_public_key,
            runner_id=self.runner_id,
            network_zone=self.config.network_zone,
            scanners=list(self.config.scanners),
            capabilities=list(self.config.capabilities),
        )

    async def submit_result(
        self,
        *,
        job_id: str,
        scan_id: str,
        status: str,
        findings: list[dict[str, Any]],
        scanner_runs: list[dict[str, Any]],
        summary: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        if not self.runner_id:
            raise RuntimeError("Runner must enroll before submitting results")
        client = self._get_client()
        resp = await client.post(
            f"/api/runners/jobs/{job_id}/result",
            json={
                "runner_id": self.runner_id,
                "scan_id": scan_id,
                # Deterministic per job: a network retry must carry the SAME
                # key or the server cannot recognise it as a duplicate.
                "idempotency_key": f"{job_id}-result",
                "status": status,
                "data_handling": self.config.data_handling,
                "summary": summary or {},
                "findings": findings,
                "scanner_runs": scanner_runs,
            },
            headers=self._auth(),
        )
        resp.raise_for_status()
        return resp.json()
