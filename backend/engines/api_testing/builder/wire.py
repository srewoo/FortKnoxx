"""Put a built request on the wire, and say which values of it must never be stored."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx

from engines.api_testing.builder.generate import Inputs
from engines.api_testing.builder.model import PreparedRequest
from engines.api_testing.evidence import record
from engines.api_testing.identities import Exchange, IdentitySession


def sent_values(request: PreparedRequest, inputs: Inputs, overlay: Mapping[str, Any]) -> list[Any]:
    form = (request.content or b"").decode("utf-8", "replace")
    if "multipart/" in (request.content_type or ""):
        parts = [p.partition("\r\n\r\n")[2].split("\r\n")[0] for p in form.split("\r\n--")]
    else:
        parts = [v for _, v in parse_qsl(form)]
    query = [v for _, v in parse_qsl(urlsplit(request.url).query)]
    return [request.json_body, parts, query, inputs.override, inputs.current, inputs.param_override,
            dict(overlay)]  # fmt: skip


async def send_prepared(who: IdentitySession, request: PreparedRequest, label: str = "baseline"):
    """``(response or None, evidence step)`` for a built request."""
    headers = {"Content-Type": request.content_type} if request.content_type else {}
    exchange = Exchange(request.method, request.url, headers, json=request.json_body, content=request.content)
    try:
        resp = await who.send(exchange)
    except httpx.HTTPError:
        resp = None
    return resp, record(label, who.identity.name, exchange, resp)
