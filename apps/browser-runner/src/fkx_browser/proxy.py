"""The browser's only way out: a forward proxy that connects to pinned addresses.

The backend resolved and approved every address. Anything else is answered 403
and counted. Plain requests are forwarded one per connection, so a kept-alive
connection cannot carry a second request to another host.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from urllib.parse import urlsplit

_MAX_HEAD = 64 * 1024
_MAX_BODY = 4 * 1024 * 1024


class PinningProxy:
    def __init__(self, pins: dict[tuple[str, int], str] | None = None) -> None:
        self.pins = {(host.lower(), port): ip for (host, port), ip in (pins or {}).items()}
        self.blocked: Counter[str] = Counter()
        self._server: asyncio.AbstractServer | None = None
        self.url = ""

    async def __aenter__(self) -> PinningProxy:
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0, limit=_MAX_HEAD)
        self.url = f"http://127.0.0.1:{self._server.sockets[0].getsockname()[1]}"
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if self._server:
            self._server.close()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            method, target, version = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
            if method == "CONNECT":
                await self._tunnel(target, reader, writer)
            else:
                await self._forward(method, target, version, head, reader, writer)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, ValueError, OSError):
            pass  # a broken or refused connection is the browser's to report
        finally:
            writer.close()

    def _pinned(self, host: str, port: int) -> str | None:
        ip = self.pins.get((host.lower(), port))
        if ip is None:
            self.blocked[host.lower()] += 1
        return ip

    async def _refuse(self, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()

    async def _tunnel(self, target: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        parts = urlsplit(f"//{target}")
        ip = self._pinned(parts.hostname or "", parts.port or 443)
        if ip is None:
            return await self._refuse(writer)
        up_reader, up_writer = await asyncio.open_connection(ip, parts.port or 443)
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))

    async def _forward(self, method: str, target: str, version: str, head: bytes,
                       reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:  # fmt: skip
        url = urlsplit(target)
        ip = self._pinned(url.hostname or "", url.port or 80) if url.scheme == "http" else None
        if ip is None:
            return await self._refuse(writer)
        headers = head.split(b"\r\n")[1:-2]
        length, kept = 0, []
        for line in headers:
            name, _, value = line.partition(b":")
            lower = name.strip().lower()
            if lower == b"transfer-encoding":
                return await self._refuse(writer)  # the body's end could not be told: a second request could hide in it
            if lower == b"content-length":
                length = int(value.strip())
            if lower not in (b"connection", b"proxy-connection", b"keep-alive"):
                kept.append(line)
        if not 0 <= length <= _MAX_BODY:
            return await self._refuse(writer)
        path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        body = await reader.readexactly(length) if length else b""
        up_reader, up_writer = await asyncio.open_connection(ip, url.port or 80)
        request = [f"{method} {path} {version}".encode("latin-1"), *kept, b"Connection: close", b"", b""]
        up_writer.write(b"\r\n".join(request) + body)
        await up_writer.drain()
        await _pipe(up_reader, writer)
        up_writer.close()


async def _pipe(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
    try:
        while data := await source.read(65536):
            sink.write(data)
            await sink.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        sink.close()
