"""Each limit on the unauthenticated port, with a test that fails without it."""

# ruff: noqa: E402 - the dnspython skip has to come before the imports that need it
from __future__ import annotations

import asyncio
import logging
import socket
import struct

import pytest

pytest.importorskip("dns", reason="dnspython is needed to build and check real DNS packets")

import dns.message

from conftest import FakeClock
from dns_support import LOOPBACK, ZONE, dns_settings, running
from fortknoxx_oob import dns_listener
from fortknoxx_oob.dns_wire import parse_query
from fortknoxx_oob.logging_setup import get_logger
from fortknoxx_oob.storage import MemoryStorage
from test_dns_abuse import QUESTION, connect, framed, header, read_reply

EXTRA_TXT = b"\x00" + struct.pack("!2HIH", 16, 1, 0, 0)


def listener(**overrides) -> dns_listener.DNSListener:
    clock = FakeClock()
    return dns_listener.DNSListener(dns_settings(**overrides), MemoryStorage(clock, 10, 10, 10), clock, get_logger())


def test_should_limit_the_extra_records_it_will_walk():
    assert parse_query(header(ar=4) + QUESTION + EXTRA_TXT * 4) is not None
    assert parse_query(header(ar=5) + QUESTION + EXTRA_TXT * 5) is None


def test_should_drop_datagrams_beyond_the_in_flight_cap(monkeypatch):
    monkeypatch.setattr(dns_listener, "MAX_UDP_IN_FLIGHT", 0)
    with running() as srv:
        assert srv.raw_udp(dns.message.make_query(ZONE, "A").to_wire()) is None


def test_should_close_a_tcp_connection_after_its_query_allowance(server):
    wire = framed(dns.message.make_query(ZONE, "A").to_wire())
    with connect(server.port) as sock:
        for _ in range(dns_listener.MAX_TCP_QUERIES):
            sock.sendall(wire)
            assert read_reply(sock).answer
        try:
            sock.sendall(wire)
            assert sock.recv(16) == b""
        except (BrokenPipeError, ConnectionResetError):
            pass  # closed with our bytes unread: closed all the same


def test_should_free_the_udp_port_when_tcp_cannot_be_bound():
    async def scenario() -> None:
        dns = listener()
        port = dns._port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as taken:
            taken.bind((LOOPBACK, port))
            taken.listen()
            with pytest.raises(OSError):
                await dns.start()
            await asyncio.sleep(0)  # the transport closes on the next loop turn
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((LOOPBACK, port))

    asyncio.run(scenario())


def test_should_log_a_flood_only_now_and_then():
    records: list[logging.LogRecord] = []
    handler = logging.Handler()
    handler.emit = records.append
    get_logger().addHandler(handler)

    async def flood() -> None:
        dns = listener(ip_burst=0, ip_rate_per_s=0.0)
        query = make_wire()
        for _ in range(2500):
            await dns.handle(query, "192.0.2.1")

    try:
        asyncio.run(flood())
    finally:
        get_logger().removeHandler(handler)
    assert 1 <= len(records) <= 3


def make_wire() -> bytes:
    return dns.message.make_query(ZONE, "A").to_wire()
