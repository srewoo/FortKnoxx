"""Send-and-record helper shared by proof tests (task 2.2)."""

from __future__ import annotations

from typing import Any

import httpx

from engines.api_testing.evidence import Step, record
from engines.api_testing.identities import Exchange, IdentitySession


async def act(label: str, session: IdentitySession, method: str, url: str,
              json: Any = None) -> tuple[httpx.Response | None, Step]:
    """Send as ``session``; a transport error yields ``(None, step)`` instead of raising."""
    exchange = Exchange(method, url, json=json)
    try:
        resp = await session.send(exchange)
    except httpx.HTTPError:
        resp = None
    return resp, record(label, session.identity.name, exchange, resp)
