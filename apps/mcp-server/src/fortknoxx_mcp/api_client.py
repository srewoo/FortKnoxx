"""Thin HTTP client for the FortKnoxx REST API.

WHY a dedicated module: keeps the MCP server's tool definitions
declarative — each tool just maps args → an `ApiClient` method call.
Auth, retry, and timeout policies live in one place. Phase 4 swaps
HTTP for in-process scanner-worker calls; only this module changes.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from .config import Settings

logger = logging.getLogger(__name__)

_AUTOFIX_TIMEOUT_S = 600.0


def _raise_with_reason(response: httpx.Response) -> None:
    """Like ``raise_for_status``, but keeps the reason the API gave: the agent can act on it."""
    if not response.is_error:
        return
    try:
        detail = response.json().get("detail")
    except (ValueError, AttributeError):
        detail = None
    message = f"HTTP {response.status_code}: {str(detail or response.reason_phrase)[:500]}"
    raise httpx.HTTPStatusError(message, request=response.request, response=response)


class ApiClient:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        # AsyncClient is lazily created on first request so the server
        # can start without a live API.
        self._client: httpx.AsyncClient | None = None

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            headers = {"User-Agent": "fortknoxx-mcp/0.1.0"}
            if self._settings.pat:
                headers["Authorization"] = f"Bearer {self._settings.pat}"
            self._client = httpx.AsyncClient(
                base_url=self._settings.api_base,
                timeout=self._settings.request_timeout_s,
                headers=headers,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _get(self, path: str, **params: Any) -> Any:
        if not self._settings.pat:
            raise RuntimeError(
                "FORTKNOXX_PAT is not set. Configure your Personal Access Token "
                "in the IDE secret store before invoking FortKnoxx tools."
            )
        client = self._ensure_client()
        resp = await client.get(path, params=params or None)
        _raise_with_reason(resp)
        return resp.json()

    async def _post(
        self,
        path: str,
        json: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        timeout_s: float | None = None,
    ) -> Any:
        if not self._settings.pat:
            raise RuntimeError(
                "FORTKNOXX_PAT is not set. Configure your Personal Access Token "
                "in the IDE secret store before invoking FortKnoxx tools."
            )
        client = self._ensure_client()
        timeout = timeout_s or httpx.USE_CLIENT_DEFAULT
        resp = await client.post(path, json=json or {}, params=params or None, timeout=timeout)
        _raise_with_reason(resp)
        return resp.json()

    # ---- Public surface used by the tool layer ---------------------- #

    async def trigger_scan(
        self, repo_id: str, profile: str | None = None, categories: list[str] | None = None
    ) -> dict[str, Any]:
        params = {k: v for k, v in {"profile": profile, "categories": ",".join(categories or [])}.items() if v}
        return await self._post(f"/api/scans/{repo_id}", params=params)

    async def list_scans(self, repo_id: str) -> list[dict[str, Any]]:
        return await self._get(f"/api/scans/{repo_id}")

    async def get_scan(self, scan_id: str) -> dict[str, Any]:
        return await self._get(f"/api/scans/detail/{scan_id}")

    async def list_findings(self, scan_id: str) -> list[dict[str, Any]]:
        return await self._get(f"/api/vulnerabilities/{scan_id}")

    async def get_finding(self, vulnerability_id: str) -> dict[str, Any]:
        return await self._get(f"/api/vulnerabilities/by-id/{vulnerability_id}")

    async def trigger_dast_scan(
        self,
        repo_id: str,
        target_url: str | None = None,
        profile: str = "safe",
        max_crawl_pages: int = 100,
        allow_private: bool = False,
    ) -> dict[str, Any]:
        return await self._post(
            f"/api/scans/{repo_id}/dast",
            json={
                "target_url": target_url,
                "profile": profile,
                "max_crawl_pages": max_crawl_pages,
                "allow_private": allow_private,
            },
        )

    async def get_scan_coverage(self, scan_id: str) -> dict[str, Any]:
        return await self._get(f"/api/scans/detail/{scan_id}/coverage")

    async def get_active_policies(self) -> dict[str, Any]:
        return await self._get("/api/policies/active")

    async def request_autofix(
        self,
        vulnerability_id: str,
        provider: str | None = None,
        model: str | None = None,
    ) -> dict[str, Any]:
        return await self._post(
            "/api/autofix",
            json={"vulnerability_id": vulnerability_id, "provider": provider, "model": model},
            # It clones, asks a model and scans the file before and after the patch.
            timeout_s=max(self._settings.request_timeout_s, _AUTOFIX_TIMEOUT_S),
        )

    async def trigger_diff_scan(
        self,
        repo_id: str,
        branch: str | None = None,
        commit_sha: str | None = None,
    ) -> dict[str, Any]:
        # The API works out the changed files from Git itself and refuses unknown fields.
        body = {"branch": branch, "commit_sha": commit_sha}
        return await self._post(f"/api/scans/{repo_id}/diff", json={k: v for k, v in body.items() if v})

    async def trigger_api_scan(
        self,
        repo_id: str,
        openapi_url: str | None = None,
        target_url: str | None = None,
    ) -> dict[str, Any]:
        return await self._post(
            f"/api/scans/{repo_id}/api-scan",
            json={"openapi_url": openapi_url, "target_url": target_url},
        )

    async def get_attack_surface(self, repo_id: str) -> dict[str, Any]:
        return await self._get(f"/api/repositories/{repo_id}/attack-surface")

    async def verify_findings(
        self,
        scan_id: str,
        finding_ids: list[str],
        environment: str = "staging",
        authorization_id: str | None = None,
    ) -> dict[str, Any]:
        return await self._post(
            f"/api/scans/{scan_id}/verify",
            json={
                "finding_ids": finding_ids,
                "verification_mode": "non_destructive",
                "environment": environment,
                "authorization_id": authorization_id,
            },
        )

    async def cancel_scan(self, scan_id: str) -> dict[str, Any]:
        return await self._post(f"/api/scans/{scan_id}/cancel")

    async def trigger_recon_scan(
        self,
        repo_id: str,
        target_url: str | None = None,
        templates: list[str] | None = None,
    ) -> dict[str, Any]:
        return await self._post(
            f"/api/scans/{repo_id}/recon",
            json={"target_url": target_url, "templates": templates},
        )

    async def get_html_report(self, scan_id: str) -> str:
        if not self._settings.pat:
            raise RuntimeError(
                "FORTKNOXX_PAT is not set. Configure your Personal Access Token "
                "in the IDE secret store before invoking FortKnoxx tools."
            )
        client = self._ensure_client()
        resp = await client.get(f"/api/reports/{scan_id}/html")
        resp.raise_for_status()
        return resp.text

    async def get_attack_chains(self, scan_id: str) -> dict[str, Any]:
        return await self._get(f"/api/scans/detail/{scan_id}/attack-chains")

    async def request_ai_fix(
        self,
        vulnerability_id: str,
        provider: str = "anthropic",
        model: str | None = None,
    ) -> dict[str, Any]:
        return await self._post(
            "/api/ai/fix-recommendation",
            json={
                "vulnerability_id": vulnerability_id,
                "provider": provider,
                "model": model,
            },
        )

    async def get_repository_stats(self, repo_id: str) -> dict[str, Any]:
        return await self._get(f"/api/stats/{repo_id}")

    # ---- SIE gap-closure endpoints ----------------------------------- #

    async def get_release_gate(self, scan_id: str) -> dict[str, Any]:
        return await self._get(f"/api/scans/detail/{scan_id}/gate")

    async def prioritize_findings(self, scan_id: str, limit: int = 25) -> dict[str, Any]:
        return await self._post(f"/api/scans/detail/{scan_id}/prioritize", params={"limit": limit})

    async def search_findings(self, **filters: Any) -> dict[str, Any]:
        params = {k: (",".join(v) if isinstance(v, list) else v) for k, v in filters.items() if v}
        return await self._get("/api/findings", **params)

    async def list_assets(self) -> dict[str, Any]:
        return await self._get("/api/assets")

    async def get_asset(self, asset_id: str) -> dict[str, Any]:
        return await self._get(f"/api/assets/{asset_id}")

    async def get_asset_history(self, asset_id: str) -> dict[str, Any]:
        return await self._get(f"/api/assets/{asset_id}/history")

    async def list_scan_profiles(self) -> dict[str, Any]:
        return await self._get("/api/policies")
