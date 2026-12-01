"""OWASP Dependency-Track integration client for CycloneDX SBOM monitoring."""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx


class DependencyTrackClient:
    """Thin async client for Dependency-Track `/api/v1/bom`."""

    def __init__(self, base_url: str, api_key: str, *, timeout_s: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_s = timeout_s

    async def upload_sbom(
        self,
        *,
        project_name: str,
        project_version: str,
        bom_payload: dict[str, Any],
        auto_create: bool = True,
        http_client: httpx.AsyncClient | None = None,
    ) -> dict[str, Any]:
        encoded_bom = base64.b64encode(json.dumps(bom_payload).encode("utf-8")).decode("ascii")
        headers = {
            "X-Api-Key": self.api_key,
            "Content-Type": "application/json",
        }
        body = {
            "projectName": project_name,
            "projectVersion": project_version,
            "autoCreate": auto_create,
            "bom": encoded_bom,
        }

        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self.timeout_s)
        try:
            resp = await client.put(
                f"{self.base_url}/api/v1/bom",
                headers=headers,
                json=body,
            )
            resp.raise_for_status()
            return resp.json()
        finally:
            if owns:
                await client.aclose()
