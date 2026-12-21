"""Client for the FortKnoxx OOB callback server (apps/oob-server).

Scanners embed ``OOBPayload.url`` / ``.hostname`` in a request; if the target
fetches it, the server records the interaction and ``wait_for_hit`` returns it.
A hit is proof of server-side fetching (blind SSRF, XXE, jku/x5u, ...).
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Protocol

import httpx

logger = logging.getLogger(__name__)

ENV_URL = "FORTKNOXX_OOB_URL"
ENV_TOKEN = "FORTKNOXX_OOB_TOKEN"  # noqa: S105 - env var name, not a secret


class OOBError(Exception):
    """The OOB server is misconfigured, unreachable or returned an unexpected response."""


@dataclass(frozen=True)
class OOBPayload:
    cid: str
    url: str
    hostname: str | None = None


@dataclass(frozen=True)
class Interaction:
    cid: str
    ts: float
    method: str
    path: str
    remote_addr: str
    via: str = "path"
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    body_sha256: str = ""


class OOBProvider(Protocol):
    async def new_payload(self) -> OOBPayload: ...
    async def interactions(self, cid: str) -> list[Interaction]: ...
    async def close(self) -> None: ...


class HTTPOOBProvider:
    """Talks to apps/oob-server. One server-side session is created lazily and purged on close."""

    def __init__(
        self,
        base_url: str,
        token: str,
        client: httpx.AsyncClient | None = None,
        timeout_s: float = 10.0,
    ) -> None:
        if not base_url or not token:
            raise OOBError("OOB base URL and registration token are required")
        self._base = base_url.rstrip("/")
        self._token = token
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=timeout_s)
        self._session_id: str | None = None
        self._secret: str | None = None
        self._lock = asyncio.Lock()

    @classmethod
    def from_env(cls, client: httpx.AsyncClient | None = None) -> HTTPOOBProvider:
        url, token = os.environ.get(ENV_URL, ""), os.environ.get(ENV_TOKEN, "")
        if not url or not token:
            raise OOBError(f"{ENV_URL} and {ENV_TOKEN} must be set")
        return cls(url, token, client=client)

    async def _request(self, method: str, path: str, bearer: str, **kwargs: object) -> httpx.Response:
        try:
            resp = await self._client.request(
                method, f"{self._base}{path}", headers={"Authorization": f"Bearer {bearer}"}, **kwargs
            )
        except httpx.HTTPError as exc:
            raise OOBError(f"OOB server request failed: {exc.__class__.__name__}") from exc
        if resp.status_code >= 400:
            raise OOBError(f"OOB server returned HTTP {resp.status_code} for {method} {path.split('?')[0]}")
        return resp

    async def _ensure_session(self) -> tuple[str, str]:
        async with self._lock:
            if self._session_id is None or self._secret is None:
                data = (await self._request("POST", "/v1/sessions", self._token)).json()
                self._session_id, self._secret = data["session_id"], data["secret"]
            return self._session_id, self._secret

    async def new_payload(self) -> OOBPayload:
        sid, secret = await self._ensure_session()
        data = (await self._request("POST", f"/v1/sessions/{sid}/payloads", secret)).json()
        return OOBPayload(cid=data["cid"], url=data["url"], hostname=data.get("hostname"))

    async def interactions(self, cid: str) -> list[Interaction]:
        sid, secret = await self._ensure_session()
        resp = await self._request("GET", f"/v1/sessions/{sid}/interactions", secret, params={"cid": cid})
        known = set(Interaction.__dataclass_fields__)
        return [Interaction(**{k: v for k, v in item.items() if k in known}) for item in resp.json()["interactions"]]

    async def close(self) -> None:
        try:
            if self._session_id and self._secret:
                await self._request("DELETE", f"/v1/sessions/{self._session_id}", self._secret)
        except OOBError as exc:
            logger.warning("OOB session purge failed (it will expire by TTL): %s", exc)
        finally:
            self._session_id = self._secret = None
            if self._owns_client:
                await self._client.aclose()


async def wait_for_hit(
    provider: OOBProvider, cid: str, timeout_s: float = 10.0, poll_s: float = 1.0
) -> Interaction | None:
    """Poll until the first interaction for ``cid`` arrives; None on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        hits = await provider.interactions(cid)
        if hits:
            return hits[0]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        await asyncio.sleep(min(poll_s, remaining))
