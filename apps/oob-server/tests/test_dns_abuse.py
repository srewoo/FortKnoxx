"""What an attacker would throw at an unauthenticated, internet-facing UDP/TCP port."""

# ruff: noqa: E402 - the dnspython skip has to come before the imports that need it
from __future__ import annotations

import contextlib
import random
import socket
import struct
import time

import pytest

from conftest import poll

pytest.importorskip("dns", reason="dnspython is needed to build and check real DNS packets")

import dns.message
import dns.rcode

from dns_support import ANSWER_IP, LOOPBACK, ZONE, running
from fortknoxx_oob import dns_listener
from fortknoxx_oob.dns_wire import parse_query


def header(qd: int = 1, an: int = 0, ns: int = 0, ar: int = 0, flags: int = 0x0100) -> bytes:
    return struct.pack("!6H", 0x1234, flags, qd, an, ns, ar)


QUESTION = b"\x03oob\x07example\x03com\x00" + struct.pack("!2H", 1, 1)
OPT = b"\x00" + struct.pack("!2HIH", 41, 1232, 0, 0)

MALFORMED = {
    "empty": b"",
    "short header": b"\x12\x34\x01",
    "no question": header(qd=0),
    "two questions": header(qd=2) + QUESTION + QUESTION,
    "question missing": header(),
    "name cut off": header() + b"\x07exam",
    "type cut off": header() + QUESTION[:-3],
    "compression pointer": header() + b"\xc0\x0c" + struct.pack("!2H", 1, 1),
    "reserved label type": header() + b"\x40a\x00" + struct.pack("!2H", 1, 1),
    "name too long": header() + (b"\x3f" + b"a" * 63) * 5 + b"\x00" + struct.pack("!2H", 1, 1),
    "already a response": header(flags=0x8000) + QUESTION,
    "answer in a query": header(an=1) + QUESTION + OPT,
    "record count too high": header(ar=2) + QUESTION + OPT,
    "record data cut off": header(ar=1) + QUESTION + OPT[:-2] + b"\x00\x08",
    "two OPT records": header(ar=2) + QUESTION + OPT + OPT,
    "trailing junk": header() + QUESTION + b"junk",
}


@pytest.mark.parametrize("wire", MALFORMED.values(), ids=MALFORMED.keys())
def test_should_drop_a_malformed_packet_and_keep_serving(server, wire):
    assert server.raw_udp(wire) is None
    assert server.udp(dns.message.make_query(ZONE, "A")).rcode() == dns.rcode.NOERROR


def test_should_never_raise_on_random_or_mutated_packets():
    rng = random.Random(20261225)
    valid = dns.message.make_query(f"{'a' * 32}.{ZONE}", "A", use_edns=0).to_wire()
    for _ in range(20_000):
        mutated = bytearray(valid[: rng.randint(0, len(valid))] if rng.random() < 0.5 else valid)
        for _ in range(rng.randint(1, 6)):
            if mutated:
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        parse_query(bytes(mutated))
        parse_query(rng.randbytes(rng.randint(0, 80)))


def test_should_stop_answering_a_flooding_source_without_blocking_http_capture():
    with running(ip_burst=2, ip_rate_per_s=0.0) as srv:
        session, cid = srv.session_and_cid()
        wire = dns.message.make_query(f"{cid}.{ZONE}", "A").to_wire()
        assert srv.raw_udp(wire, timeout=2.0) and srv.raw_udp(wire, timeout=2.0)
        assert srv.raw_udp(wire) is None
        # Spoofed UDP must not be able to use up the HTTP capture allowance of an address.
        srv.client.get(f"/i/{cid}")
        assert sorted(h["via"] for h in poll(srv.client, session, cid)) == ["dns", "path"]  # retries count once


def test_should_keep_answering_but_stop_recording_a_noisy_cid():
    with running(cid_burst=1, cid_rate_per_s=0.0) as srv:
        session, cid = srv.session_and_cid()
        for _ in range(3):
            assert srv.udp(dns.message.make_query(f"{cid}.{ZONE}", "A")).answer
        srv.client.get(f"/i/{cid}")
        assert sorted(h["via"] for h in poll(srv.client, session, cid)) == ["dns", "path"]


def connect(port: int, timeout: float = 3.0) -> socket.socket:
    return socket.create_connection((LOOPBACK, port), timeout=timeout)


def framed(wire: bytes) -> bytes:
    return struct.pack("!H", len(wire)) + wire


def read_reply(sock: socket.socket) -> dns.message.Message:
    stream = sock.makefile("rb")
    (length,) = struct.unpack("!H", stream.read(2))
    return dns.message.from_wire(stream.read(length))


def test_should_serve_several_queries_on_one_tcp_connection(server):
    with connect(server.port) as sock:
        for name in (ZONE, f"ns1.{ZONE}"):
            query = dns.message.make_query(name, "A")
            sock.sendall(framed(query.to_wire()))
            assert read_reply(sock).id == query.id


@pytest.mark.parametrize("payload", [b"\xff\xff" + b"a" * 100, framed(b"nonsense"), framed(b"")])
def test_should_close_a_tcp_connection_that_sends_rubbish(server, payload):
    with connect(server.port) as sock:
        sock.sendall(payload)
        # A reset means it closed with unread bytes still queued: closed all the same.
        with contextlib.suppress(ConnectionResetError):
            assert sock.recv(16) == b""


def test_should_close_an_idle_or_trickling_tcp_connection(monkeypatch):
    monkeypatch.setattr(dns_listener, "TCP_IDLE_S", 0.2)
    with running() as srv, connect(srv.port) as sock:
        sock.sendall(b"\x00")  # half a length prefix, then nothing
        started = time.monotonic()
        assert sock.recv(16) == b""
        assert time.monotonic() - started < 2.0


def test_should_cap_open_tcp_connections(monkeypatch):
    monkeypatch.setattr(dns_listener, "MAX_TCP_CONNECTIONS", 2)
    with running() as srv:
        held = [connect(srv.port), connect(srv.port)]
        try:
            query = framed(dns.message.make_query(ZONE, "A").to_wire())
            for sock in held:  # both are known to be served before the third arrives
                sock.sendall(query)
                assert read_reply(sock).answer
            with connect(srv.port) as extra:
                assert extra.recv(16) == b""
            assert ANSWER_IP in str(srv.udp(dns.message.make_query(ZONE, "A")).answer[0])
        finally:
            for sock in held:
                sock.close()


def test_should_shut_down_with_a_tcp_connection_open_and_free_the_port():
    with running() as srv:
        lingering = connect(srv.port)
    try:
        assert lingering.recv(16) == b""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((LOOPBACK, srv.port))
    finally:
        lingering.close()
