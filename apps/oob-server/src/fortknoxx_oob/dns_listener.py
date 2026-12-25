"""Authoritative DNS over UDP and TCP (RFC 7766) for the callback zone."""

from __future__ import annotations

import asyncio
import logging
import struct
from collections.abc import Callable, Coroutine
from typing import Any

from .config import Settings
from .dns_record import DNSRecorder
from .dns_wire import parse_query
from .dns_zone import Zone
from .ratelimit import TokenBucketLimiter
from .storage import Storage

TCP_IDLE_S = 5.0
MAX_TCP_CONNECTIONS = 64
MAX_TCP_QUERIES = 10
MAX_TCP_MESSAGE = 4096
MAX_UDP_IN_FLIGHT = 256
_DROP_LOG_EVERY = 1000


class DNSListener:
    def __init__(self, settings: Settings, storage: Storage, clock: Callable[[], float], log: logging.Logger) -> None:
        assert settings.domain and settings.dns_answer_ip  # Settings.validate() guarantees both
        self._host, self._port = settings.host, settings.dns_port
        self._zone = Zone(settings.domain, settings.dns_answer_ip, settings.dns_ttl)
        self._storage = storage
        self._recorder = DNSRecorder(settings, storage, clock, log)
        limits = (settings.ip_rate_per_s, settings.ip_burst, clock, settings.max_rate_keys)
        # Payload lookups have their own allowance, so that other names asked from the
        # same address (often a shared forwarder) cannot silence a callback.
        self._sources, self._callers = TokenBucketLimiter(*limits), TokenBucketLimiter(*limits)
        self._log = log
        self._udp: asyncio.DatagramTransport | None = None
        self._tcp: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._connections: set[asyncio.StreamWriter] = set()
        self._dropped = 0

    async def start(self) -> None:
        """Bind both ports or neither; a bind error stops the server from starting."""
        loop = asyncio.get_running_loop()
        self._udp, _ = await loop.create_datagram_endpoint(
            lambda: _UDPProtocol(self), local_addr=(self._host, self._port)
        )
        try:
            self._tcp = await asyncio.start_server(self._serve_tcp, self._host, self._port)
        except OSError:
            self._udp.close()
            raise
        self._log.info("dns_listening", extra={"port": self._port})

    async def close(self) -> None:
        if self._udp:
            self._udp.close()
        if self._tcp:
            self._tcp.close()
        for writer in self._connections:
            writer.close()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._tcp:
            await self._tcp.wait_closed()

    async def handle(self, wire: bytes, remote: str) -> bytes | None:
        """The reply to send, or None to stay silent."""
        query = parse_query(wire)
        if query is None:
            return None
        answer = self._zone.answer(query)
        cid = answer.cid
        live = cid is not None and await self._storage.session_id_for_cid(cid) is not None
        if not (self._callers if live else self._sources).allow(remote):
            if live:
                await self._storage.count_dropped(cid)
            self._count_drop("dns_source_rate_limited")
            return None
        if live:
            await self._recorder.record(cid, query, remote)
        return answer.wire

    def _count_drop(self, reason: str) -> None:
        # Sampled: a flood must not turn into a flood of log lines.
        if self._dropped % _DROP_LOG_EVERY == 0:
            self._log.warning(reason, extra={"dropped_so_far": self._dropped + 1})
        self._dropped += 1

    def datagram(self, wire: bytes, addr: tuple[Any, ...]) -> None:
        if len(self._tasks) >= MAX_UDP_IN_FLIGHT:
            self._count_drop("dns_overloaded")
            return
        self._spawn(self._reply_udp(wire, addr))

    def udp_error(self, exc: Exception) -> None:
        self._log.warning("dns_udp_error", extra={"reason": type(exc).__name__})

    def _spawn(self, work: Coroutine[Any, Any, None]) -> None:
        task = asyncio.create_task(work)
        self._tasks.add(task)
        task.add_done_callback(self._finished)

    def _finished(self, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            self._log.error("dns_query_failed", exc_info=task.exception())

    async def _reply_udp(self, wire: bytes, addr: tuple[Any, ...]) -> None:
        response = await self.handle(wire, addr[0])
        if response is not None and self._udp is not None:
            self._udp.sendto(response, addr)

    async def _serve_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if len(self._connections) >= MAX_TCP_CONNECTIONS:
            self._count_drop("dns_tcp_connections_full")
            writer.close()
            return
        self._connections.add(writer)
        try:
            await self._converse(reader, writer)
        except (TimeoutError, asyncio.IncompleteReadError, ConnectionError) as exc:
            self._log.debug("dns_tcp_closed", extra={"reason": type(exc).__name__})
        except Exception:
            self._log.exception("dns_query_failed")
        finally:
            self._connections.discard(writer)
            writer.close()

    async def _converse(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        remote = peer[0] if peer else "unknown"
        for _ in range(MAX_TCP_QUERIES):
            # One deadline for the whole message, so a byte at a time cannot hold the slot.
            wire = await asyncio.wait_for(_read_message(reader), TCP_IDLE_S)
            response = await self.handle(wire, remote) if wire else None
            if response is None:
                return
            writer.write(struct.pack("!H", len(response)) + response)
            await asyncio.wait_for(writer.drain(), TCP_IDLE_S)


async def _read_message(reader: asyncio.StreamReader) -> bytes:
    """One length-prefixed message (RFC 1035 s4.2.2); empty when too large to accept."""
    (length,) = struct.unpack("!H", await reader.readexactly(2))
    if length > MAX_TCP_MESSAGE:
        return b""
    return await reader.readexactly(length)


class _UDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, listener: DNSListener) -> None:
        self._listener = listener

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        self._listener.datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        self._listener.udp_error(exc)
