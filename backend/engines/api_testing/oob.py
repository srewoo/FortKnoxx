"""Client for the FortKnoxx OOB callback server (apps/oob-server).

Scanners embed ``OOBPayload.url`` / ``.hostname`` in a request; if the target
fetches it, the server records the interaction and ``wait_for_hit`` returns it.
An HTTP hit (``path`` or ``host``) is proof of server-side fetching (blind SSRF,
XXE, jku/x5u, ...). A ``dns`` hit only shows that something resolved the name,
which safe code does before refusing a URL: ``wait_for_callback`` reports it
apart, with everything else that makes silence inconclusive.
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


_WARNING_TEXT = {
    "public_base_unreachable": "the payload address points at loopback, so targets elsewhere cannot call back",
}


@dataclass(frozen=True)
class CallbackResult:
    hit: Interaction | None = None  # the target fetched the URL
    dns: Interaction | None = None  # the name was looked up, nothing more
    dropped: int = 0  # callbacks the server's rate limit discarded
    warnings: tuple[str, ...] = ()

    @property
    def undecided(self) -> str | None:
        """Why the absence of a fetch must not be read as "not vulnerable"."""
        if self.hit is not None:
            return None
        reasons = [_WARNING_TEXT.get(code, code) for code in self.warnings]
        if self.dns is not None:
            reasons.append("the name was looked up but never fetched")
        if self.dropped:
            reasons.append(f"{self.dropped} callback(s) were discarded by the server's rate limit")
        return "; ".join(reasons) or None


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
        self.warnings: tuple[str, ...] = ()
        self._dropped: dict[str, int] = {}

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
                self.warnings = tuple(data.get("warnings", ()))
            return self._session_id, self._secret

    async def new_payload(self) -> OOBPayload:
        sid, secret = await self._ensure_session()
        data = (await self._request("POST", f"/v1/sessions/{sid}/payloads", secret)).json()
        return OOBPayload(cid=data["cid"], url=data["url"], hostname=data.get("hostname"))

    async def interactions(self, cid: str) -> list[Interaction]:
        sid, secret = await self._ensure_session()
        resp = await self._request("GET", f"/v1/sessions/{sid}/interactions", secret, params={"cid": cid})
        data = resp.json()
        self._dropped[cid] = data.get("dropped", 0)
        known = set(Interaction.__dataclass_fields__)
        return [Interaction(**{k: v for k, v in item.items() if k in known}) for item in data["interactions"]]

    def dropped(self, cid: str) -> int:
        """As of the last ``interactions(cid)`` call."""
        return self._dropped.get(cid, 0)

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


async def wait_for_callback(
    provider: OOBProvider, cid: str, timeout_s: float = 10.0, poll_s: float = 1.0
) -> CallbackResult:
    """Poll until ``cid`` is fetched or time runs out. A lookup alone keeps the wait going."""
    deadline = time.monotonic() + timeout_s
    while True:
        hits = await provider.interactions(cid)
        fetch = next((h for h in hits if h.via != "dns"), None)
        remaining = deadline - time.monotonic()
        if fetch is not None or remaining <= 0:
            break
        await asyncio.sleep(min(poll_s, remaining))
    dropped = getattr(provider, "dropped", None)
    return CallbackResult(
        hit=fetch,
        dns=next((h for h in hits if h.via == "dns"), None),
        dropped=dropped(cid) if dropped else 0,
        warnings=getattr(provider, "warnings", ()),
    )


async def wait_for_hit(
    provider: OOBProvider, cid: str, timeout_s: float = 10.0, poll_s: float = 1.0
) -> Interaction | None:
    """The first HTTP interaction for ``cid``; None on timeout (see ``wait_for_callback``)."""
    return (await wait_for_callback(provider, cid, timeout_s, poll_s)).hit
