"""Send an allowed request ourselves, through the pinning proxy, and hand the answer to the page."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx

_MAX_BODY = 10 * 1024 * 1024
# Meaningless or wrong once the body has been read and decoded here.
_DROPPED = frozenset({"content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive"})


class Answer:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status, self.headers, self.body = status, headers, body


def _headers(response: httpx.Response) -> dict[str, str]:
    """Repeated headers joined as Playwright expects them; only Set-Cookie may not be comma-joined."""
    out: dict[str, str] = {}
    for name, value in response.headers.multi_items():
        lower = name.lower()
        if lower in _DROPPED:
            continue
        out[lower] = f"{out[lower]}{chr(10) if lower == 'set-cookie' else ', '}{value}" if lower in out else value
    return out


@asynccontextmanager
async def sender(proxy_url: str) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(proxy=proxy_url, trust_env=False, follow_redirects=False, timeout=15) as client:
        yield client


async def send(client: httpx.AsyncClient, method: str, url: str, headers: dict[str, str]) -> Answer:
    async with client.stream(method, url, headers=headers) as response:
        body = bytearray()
        async for chunk in response.aiter_bytes():
            body += chunk
            if len(body) > _MAX_BODY:
                raise httpx.ReadError("response too large")
        client.cookies.clear()  # the browser holds the cookies; this client must remember none
        return Answer(response.status_code, _headers(response), bytes(body))
