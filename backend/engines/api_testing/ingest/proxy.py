"""Listen-mode recording reverse proxy for TEST environments (task 4.9, ADR-011).

Explicit capture only: a plain reverse proxy bound to loopback that forwards to
the one registered target. There is no TLS interception, no CA, no forward
proxying (absolute-form and CONNECT requests are refused) and it will not start
against a production target. Each exchange is masked (``ingest.model``) and
buffered in memory; ``stop()`` flushes route templates to ``api_imported_routes``.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from typing import Any
from urllib.parse import urlsplit

import httpx

from engines.api_testing.egress import EgressBlocked, EgressPolicy
from engines.api_testing.http import build_client
from engines.api_testing.ingest.model import ImportedExchange, build_exchange
from engines.api_testing.ingest.store import import_routes

logger = logging.getLogger("fortknoxx.ingest.proxy")
_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
        "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding", "content-encoding"}
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_REASONS = {200: "OK", 400: "Bad Request", 411: "Length Required", 413: "Payload Too Large",
            405: "Method Not Allowed", 408: "Request Timeout", 502: "Bad Gateway"}


class ProxyRefused(RuntimeError):
    """The proxy will not start for this repository."""


class _Reject(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


class RecordingProxy:
    def __init__(self, repo: dict[str, Any], db: Any, *, host: str = "127.0.0.1", port: int = 0,
                 inner: httpx.AsyncBaseTransport | None = None, resolver: Any = None,
                 max_exchanges: int = 500, max_request_body: int = 1_048_576,
                 max_response_body: int = 5_242_880, idle_timeout_s: float = 300.0,
                 read_timeout_s: float = 10.0) -> None:
        if repo.get("target_environment") == "production":
            raise ProxyRefused("recording proxy refuses production targets")
        base = str(repo.get("target_url") or repo.get("dast_url") or "")
        parts = urlsplit(base)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ProxyRefused("repository has no registered target URL")
        self.repo_id = str(repo["id"])
        self.db, self.host, self.port = db, host, port
        self._base = base.rstrip("/")
        self._inner, self._resolver = inner, resolver
        self._allow_private = bool(repo.get("allow_private_dast"))
        self._target_host = parts.hostname.lower()
        self.max_exchanges, self.max_request_body = max_exchanges, max_request_body
        self.max_response_body, self.idle_timeout_s = max_response_body, idle_timeout_s
        self.read_timeout_s = read_timeout_s
        self.exchanges: list[ImportedExchange] = []
        self.dropped = 0
        self.idle_expired = False
        self._server: asyncio.AbstractServer | None = None
        self._client: httpx.AsyncClient | None = None
        self._watchdog: asyncio.Task[None] | None = None
        self._last = time.monotonic()

    @property
    def running(self) -> bool:
        return self._server is not None and self._server.is_serving()

    async def start(self) -> int:
        policy = EgressPolicy(scan_id=f"proxy-{uuid.uuid4().hex[:8]}", allowed_hosts={self._target_host},
                              allow_private=self._allow_private, rate_per_s=50, burst=50,
                              **({"resolver": self._resolver} if self._resolver else {}))
        self._client = build_client(policy, inner=self._inner, timeout_s=30.0)
        self._server = await asyncio.start_server(self._handle, self.host, self.port, limit=65536)
        self.port = self._server.sockets[0].getsockname()[1]
        self._last = time.monotonic()
        self._watchdog = asyncio.create_task(self._watch())
        return self.port

    async def stop(self) -> dict[str, Any]:
        if self._watchdog:
            self._watchdog.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._watchdog
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        if self._client:
            await self._client.aclose()
        result = await import_routes(self.db, self.repo_id, self.exchanges, "proxy")
        return {**result, "dropped": self.dropped, "idle_expired": self.idle_expired}

    async def _watch(self) -> None:
        interval = max(min(self.idle_timeout_s / 4, 5.0), 0.05)
        while True:
            await asyncio.sleep(interval)
            if time.monotonic() - self._last > self.idle_timeout_s:
                self.idle_expired = True
                if self._server:
                    self._server.close()
                logger.info("recording proxy idle timeout", extra={"repo_id": self.repo_id})
                return

    async def _read_request(self, reader: asyncio.StreamReader) -> tuple[str, str, list[tuple[str, str]], bytes]:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), self.read_timeout_s)
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, version = lines[0].split(" ")
        except ValueError as exc:
            raise _Reject(400) from exc
        if not version.startswith("HTTP/1."):
            raise _Reject(400)
        if method not in _METHODS:
            raise _Reject(405)
        if not target.startswith("/") or target.startswith("//"):
            raise _Reject(400)  # no absolute-form / CONNECT: this is not a forward proxy
        headers = [(k.strip(), v.strip()) for k, _, v in (ln.partition(":") for ln in lines[1:] if ln)]
        names = {k.lower(): v for k, v in headers}
        if "chunked" in names.get("transfer-encoding", "").lower():
            raise _Reject(411)
        try:
            length = int(names.get("content-length", "0"))
        except ValueError as exc:
            raise _Reject(400) from exc
        if length < 0 or length > self.max_request_body:
            raise _Reject(413)
        body = await asyncio.wait_for(reader.readexactly(length), self.read_timeout_s) if length else b""
        return method, target, headers, body

    async def _forward(self, method: str, target: str, headers: list[tuple[str, str]],
                       body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        assert self._client is not None
        fwd = {k: v for k, v in headers if k.lower() not in _HOP}
        fwd["Accept-Encoding"] = "identity"
        try:
            async with self._client.stream(method, self._base + target, headers=fwd, content=body or None) as resp:
                chunks, size = [], 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > self.max_response_body:
                        raise _Reject(502)
                    chunks.append(chunk)
                return resp.status_code, list(resp.headers.multi_items()), b"".join(chunks)
        except (EgressBlocked, httpx.HTTPError) as exc:
            logger.warning("proxy upstream failure: %s", type(exc).__name__)
            raise _Reject(502) from exc

    def _record(self, method: str, target: str, headers: list[tuple[str, str]], body: bytes,
                status: int, resp_headers: list[tuple[str, str]]) -> None:
        if len(self.exchanges) >= self.max_exchanges:
            self.dropped += 1
            return
        ctype = next((v for k, v in resp_headers if k.lower() == "content-type"), None)
        ex = build_exchange(method, self._base + target, headers, body, status, ctype)
        if ex is not None:
            self.exchanges.append(ex)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._last = time.monotonic()
        try:
            try:
                method, target, headers, body = await self._read_request(reader)
                status, resp_headers, payload = await self._forward(method, target, headers, body)
                self._record(method, target, headers, body, status, resp_headers)
            except _Reject as rej:
                status, resp_headers, payload = rej.status, [], b""
            except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                status, resp_headers, payload = 408, [], b""
            out = [f"HTTP/1.1 {status} {_REASONS.get(status, 'Status')}"]
            out += [f"{k}: {v}" for k, v in resp_headers if k.lower() not in _HOP]
            out += [f"Content-Length: {len(payload)}", "Connection: close", "", ""]
            writer.write("\r\n".join(out).encode("latin-1", "replace") + payload)
            await writer.drain()
        except (ConnectionError, OSError):
            logger.debug("proxy client disconnected")
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()
            self._last = time.monotonic()
