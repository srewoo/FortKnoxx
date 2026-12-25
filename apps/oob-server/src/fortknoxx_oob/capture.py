"""Interaction capture: path-based (/i/{cid}) and Host-header based ({cid}.{domain})."""

from __future__ import annotations

import hashlib
import re
import secrets
from typing import TYPE_CHECKING

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse
from starlette.responses import Response

from .masking import select_headers
from .models import Interaction

if TYPE_CHECKING:
    from .app import AppState

CID_RE = re.compile(r"^[a-f0-9]{32}$")
FIXED_BODY = "ok\n"
RESERVED_PREFIXES = ("/v1/", "/healthz")
ALL_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


def fixed_response() -> Response:
    # Identical for known, unknown, rate-limited and expired cids: the server is not an oracle.
    return PlainTextResponse(FIXED_BODY, status_code=200)


def new_cid() -> str:
    return secrets.token_hex(16)  # 128 bits, lowercase hex: URL and DNS-label safe


def cid_from_host(host_header: str, domain: str | None) -> str | None:
    if not domain:
        return None
    host = host_header.split(":", 1)[0].lower().rstrip(".")
    suffix = "." + domain
    if not host.endswith(suffix):
        return None
    label = host[: -len(suffix)].rsplit(".", 1)[-1]
    return label if CID_RE.match(label) else None


async def _read_prefix(request: Request, limit: int) -> tuple[bytes, bool]:
    """Read at most limit+1 bytes so a huge upload cannot exhaust memory."""
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > limit:
            return bytes(buf[:limit]), True
    return bytes(buf), False


async def record(state: AppState, request: Request, cid: str, via: str) -> None:
    """Record an interaction if the cid is live and rate limits allow. Never raises to the caller."""
    remote = request.client.host if request.client else "unknown"
    if not (state.cid_limiter.allow(cid) and state.ip_limiter.allow(remote)):
        await state.storage.count_dropped(cid)
        state.log.warning("interaction_rate_limited", extra={"cid_prefix": cid[:8]})
        return
    if await state.storage.session_id_for_cid(cid) is None:
        return
    body, truncated = await _read_prefix(request, state.settings.max_body_bytes)
    now = state.clock()
    path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    interaction = Interaction(
        id=secrets.token_hex(8),
        cid=cid,
        ts=now,
        expires_at=now + state.settings.interaction_ttl_s,
        method=request.method,
        path=path[:1024],
        remote_addr=remote,
        headers=select_headers(request.headers.items()),
        body=body.decode("utf-8", errors="replace"),
        body_sha256=hashlib.sha256(body).hexdigest(),
        body_truncated=truncated,
        via=via,
    )
    if await state.storage.add_interaction(interaction):
        state.log.info("interaction_recorded", extra={"cid_prefix": cid[:8], "method": request.method, "via": via})


def build_capture_router(state: AppState) -> APIRouter:
    router = APIRouter()

    async def handle(request: Request, cid: str, rest: str = "") -> Response:
        if CID_RE.match(cid):
            await record(state, request, cid, "path")
        return fixed_response()

    router.add_api_route("/i/{cid}", handle, methods=ALL_METHODS, include_in_schema=False)
    router.add_api_route("/i/{cid}/{rest:path}", handle, methods=ALL_METHODS, include_in_schema=False)
    return router
