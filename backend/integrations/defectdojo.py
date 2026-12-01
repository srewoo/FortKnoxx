"""DefectDojo integration client for vulnerability triage sync."""

from __future__ import annotations

import json
from typing import Any

import httpx


class DefectDojoClient:
    """Thin async client for DefectDojo v2 `/api/v2/import-scan/`."""

    def __init__(self, base_url: str, api_token: str, *, timeout_s: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.timeout_s = timeout_s

    async def import_scan(
        self,
        *,
        engagement_id: int,
        scan_type: str,
        report_payload: dict[str, Any],
        minimum_severity: str = "Low",
        active: bool = True,
        verified: bool = False,
        http_client: httpx.AsyncClient | None = None,
    ) -> dict[str, Any]:
        headers = {"Authorization": f"Token {self.api_token}"}
        data = {
            "engagement": str(engagement_id),
            "scan_type": scan_type,
            "minimum_severity": minimum_severity,
            "active": str(active).lower(),
            "verified": str(verified).lower(),
        }
        files = {
            "file": ("fortknoxx-report.json", json.dumps(report_payload).encode("utf-8"), "application/json")
        }

        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self.timeout_s)
        try:
            resp = await client.post(
                f"{self.base_url}/api/v2/import-scan/",
                headers=headers,
                data=data,
                files=files,
            )
            resp.raise_for_status()
            return resp.json()
        finally:
            if owns:
                await client.aclose()
