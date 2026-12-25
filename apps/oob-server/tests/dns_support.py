"""Helpers for driving the DNS listener with real packets on 127.0.0.1."""

from __future__ import annotations

import socket
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient

from conftest import FakeClock, make_settings, new_payload, register
from fortknoxx_oob.app import create_app

# dnspython is a test-only dependency: the server parses the wire format itself.
pytest.importorskip("dns", reason="dnspython is needed to build and check real DNS packets")

import dns.message  # noqa: E402
import dns.query  # noqa: E402

LOOPBACK = "127.0.0.1"
ANSWER_IP = "203.0.113.7"  # TEST-NET-3: only ever returned as record data, never contacted
ZONE = "oob.example.com"


def free_port() -> int:
    """A port that is free for both UDP and TCP on loopback."""
    for _ in range(20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind((LOOPBACK, 0))
            port = tcp.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                try:
                    udp.bind((LOOPBACK, port))
                except OSError:
                    continue
                return port
    raise RuntimeError("no free UDP+TCP port found")


def dns_settings(**overrides):
    base = {"dns_enabled": True, "dns_answer_ip": ANSWER_IP, "dns_port": free_port(), "host": LOOPBACK}
    base.update(overrides)
    return make_settings(**base)


class Running:
    def __init__(self, client: TestClient, port: int, clock: FakeClock) -> None:
        self.client, self.port, self.clock = client, port, clock

    def session_and_cid(self) -> tuple[dict, str]:
        session = register(self.client)
        return session, new_payload(self.client, session)["cid"]

    def udp(self, query: dns.message.Message, timeout: float = 2.0) -> dns.message.Message:
        return dns.query.udp(query, LOOPBACK, port=self.port, timeout=timeout)

    def tcp(self, query: dns.message.Message, timeout: float = 2.0) -> dns.message.Message:
        return dns.query.tcp(query, LOOPBACK, port=self.port, timeout=timeout)

    def raw_udp(self, wire: bytes, timeout: float = 0.4) -> bytes | None:
        """Send bytes as they are; None when the server stays silent."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(wire, (LOOPBACK, self.port))
            try:
                return sock.recv(4096)
            except TimeoutError:
                return None


@contextmanager
def running(**overrides) -> Iterator[Running]:
    """The real app with its lifespan, so the listener is the one production starts."""
    clock = FakeClock()
    settings = dns_settings(**overrides)
    with TestClient(create_app(settings, clock=clock)) as client:
        yield Running(client, settings.dns_port, clock)
