"""Egress policy for live API tests (PRD Part II task 2.6).

Decides, per outgoing request, whether it may leave and where it connects:

* **Host allowlist** — only the registered target's hosts.
* **DNS pinning** — the first resolution of a name is pinned and every
  request connects to that pinned address. If a later resolution of a name
  that first resolved public returns a private, loopback, link-local or
  metadata address, the request is blocked (DNS rebinding).
* **Token-bucket rate limit** per host.
* **Back-off on overload**: when most recent responses from a host say it
  can't keep up, pause before sending more (exponential, capped). That is a
  429, 502, 503 or 504, and a 500 from a path that worked before. Some apps
  answer every unknown path with a 500; those only slow the scan down. A part
  of the site that has only ever answered 502/503/504, while another part
  answered properly in the meantime, is a component that is down, not a
  server that is busy: it doesn't slow the scan.
* **Lost target**: after ``lost_after`` requests in a row that could not even
  connect, the target counts as gone. Requests then fail at once instead of
  each waiting for a timeout; one is let through every ``recheck_s`` seconds
  to see whether it is back. ``lost`` stays set, so the scan is reported as
  incomplete, not clean. A slow or reset answer is not a lost target.
* **Kill switch** — ``stop()`` blocks every further request of the scan,
  except those sent inside ``cleanup_window``: deleting and restoring what the
  scan itself changed. Every other rule still applies to them.

Every allow/block decision is logged as one JSON line.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import socket
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from engines.api_testing.login_state import cleanup_allowed
from services.target_guard import _is_blocked_ip

logger = logging.getLogger("fortknoxx.egress")

Resolver = Callable[[str, int], list[str]]
OVERLOADED = frozenset({429, 502, 503, 504})
METADATA_IPS = {"169.254.169.254", "fd00:ec2::254", "100.100.100.200"}


class EgressBlocked(RuntimeError):
    """The egress policy refused a request; nothing was sent."""


_cleaning: ContextVar[bool] = ContextVar("fortknoxx_cleaning", default=False)


@contextmanager
def cleanup_window() -> Iterator[None]:
    """For requests that undo what the scan did: a stopped scan must still be able to send them."""
    token = _cleaning.set(True)
    try:
        with cleanup_allowed():  # and a doubtful session may sign in again for it
            yield
    finally:
        _cleaning.reset(token)


def system_resolver(host: str, port: int) -> list[str]:
    return sorted({info[4][0] for info in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)})


def _is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
                or addr.is_multicast or addr.is_unspecified or ip in METADATA_IPS)


@dataclass
class TokenBucket:
    rate_per_s: float
    burst: int
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep
    _tokens: float = field(init=False)
    _last: float = field(init=False)

    def __post_init__(self) -> None:
        self._tokens, self._last = float(self.burst), self.clock()

    async def acquire(self) -> None:
        while True:
            now = self.clock()
            self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate_per_s)
            self._last = now
            # Epsilon: after sleeping exactly (1 - tokens) / rate, float rounding can
            # leave 0.9999999…, and a vanishing sleep would then spin forever.
            if self._tokens >= 1 - 1e-9:
                self._tokens = max(0.0, self._tokens - 1)
                return
            await self.sleep((1 - self._tokens) / self.rate_per_s)


@dataclass
class EgressPolicy:
    """Per-scan egress rules. One instance per scan; not shared across scans."""

    scan_id: str
    allowed_hosts: set[str]
    allow_private: bool = False
    rate_per_s: float = 10.0
    burst: int = 10
    spike_window: int = 10
    spike_ratio: float = 0.5
    backoff_s: float = 2.0
    max_backoff_s: float = 60.0
    error_pause_s: float = 0.2
    dead_after: int = 3  # gateway errors, and no success, before a part of the site counts as down
    lost_after: int = 10
    recheck_s: float = 5.0
    lost: bool = False
    _failures: dict[str, int] = field(default_factory=dict)
    _last_try: dict[str, float] = field(default_factory=dict)
    _seq: dict[str, int] = field(default_factory=dict)  # answers received per host
    _last_ok: dict[str, int] = field(default_factory=dict)  # _seq of the host's last answer below 400
    _down: set[tuple[str, str]] = field(default_factory=set)
    _worked: set[tuple[str, str]] = field(default_factory=set)
    _areas: dict[tuple[str, str], list[int]] = field(default_factory=dict)  # (host, /first/second) -> [answered, gateway errors, first error at]
    resolver: Resolver = system_resolver
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep
    stopped: bool = False
    stats: dict[str, int] = field(default_factory=lambda: {"allowed": 0, "blocked": 0, "backoffs": 0})
    _pins: dict[str, tuple[str, bool]] = field(default_factory=dict)
    _buckets: dict[str, TokenBucket] = field(default_factory=dict)
    _recent: dict[str, deque] = field(default_factory=dict)
    _errors: dict[str, deque] = field(default_factory=dict)
    _penalty: dict[str, float] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.allowed_hosts = {h.lower().rstrip(".") for h in self.allowed_hosts if h}

    def stop(self) -> None:
        self.stopped = True
        self._log("stop", "*", "kill switch engaged")

    def _log(self, decision: str, host: str, reason: str, **extra: Any) -> None:
        record = {"event": "egress", "scan_id": self.scan_id, "decision": decision,
                  "host": host, "reason": reason, **extra}
        logger.info(json.dumps(record, sort_keys=True))

    def _block(self, host: str, reason: str) -> EgressBlocked:
        self.stats["blocked"] += 1
        self._log("block", host, reason)
        return EgressBlocked(f"egress blocked for {host}: {reason}")

    def resolve_pinned(self, host: str, port: int) -> str:
        """Address to connect to for ``host``; raises ``EgressBlocked``."""
        host = host.lower().rstrip(".")
        if self.stopped and not _cleaning.get():
            raise self._block(host, "scan stopped")
        if host not in self.allowed_hosts:
            raise self._block(host, "host not in scan allowlist")
        try:
            ipaddress.ip_address(host)
            addresses = [host]
        except ValueError:
            try:
                addresses = self.resolver(host, port)
            except OSError as exc:
                raise self._block(host, f"resolution failed: {type(exc).__name__}") from exc
        if not addresses:
            raise self._block(host, "no addresses")
        bad = [a for a in addresses if a in METADATA_IPS or _is_blocked_ip(a, allow_private=self.allow_private)]
        pinned = self._pins.get(host)
        if pinned and pinned[1] and any(not _is_public(a) for a in addresses):
            raise self._block(host, f"DNS rebinding: public name now resolves to {addresses[0]}")
        if bad:
            raise self._block(host, f"resolves to blocked address {bad[0]}")
        if not pinned:
            pinned = (addresses[0], all(_is_public(a) for a in addresses))
            self._pins[host] = pinned
        return pinned[0]

    async def before_send(self, host: str) -> None:
        host = host.lower()
        bucket = self._buckets.setdefault(
            host, TokenBucket(self.rate_per_s, self.burst, clock=self.clock, sleep=self.sleep))
        penalty = self._penalty.get(host, 0.0)
        if penalty:
            self.stats["backoffs"] += 1
            self._log("backoff", host, "server errors", seconds=penalty)
            await self.sleep(penalty)
        await bucket.acquire()
        self.stats["allowed"] += 1

    def connection_failed(self, host: str) -> None:
        """The request could not connect at all (refused, unreachable, connect timeout)."""
        host = host.lower()
        self._failures[host] = self._failures.get(host, 0) + 1
        self._last_try[host] = self.clock()
        if self._failures[host] == self.lost_after:
            self.lost = True
            self._log("lost", host, f"{self.lost_after} requests in a row could not connect")

    def is_gone(self, host: str) -> bool:
        """True while the target cannot be reached; one caller every ``recheck_s`` seconds is told False, to look again."""
        host = host.lower()
        if self._failures.get(host, 0) < self.lost_after:
            return False
        if self.clock() - self._last_try.get(host, 0.0) >= self.recheck_s:
            self._last_try[host] = self.clock()
            return False
        return True

    def after_response(self, host: str, status: int, path: str = "") -> None:
        host = host.lower()
        self._failures[host] = 0
        if status < 400 and len(self._worked) < 5000:
            self._worked.add((host, path))
        is_overloaded = status in OVERLOADED or (status >= 500 and (host, path) in self._worked)
        if self._is_down(host, path, status):
            is_overloaded = False
        current = self._penalty.get(host, 0.0)
        if self._is_spiking(self._recent, host, is_overloaded):
            # Only another overloaded answer raises the pause; a good one, while the bad ones age out, halves it.
            if not is_overloaded:
                self._penalty[host] = current / 2
            else:
                grown = current * 2 if current >= self.backoff_s else self.backoff_s
                self._penalty[host] = min(self.max_backoff_s, grown)
        elif self._is_spiking(self._errors, host, status >= 500 and not is_overloaded):
            self._penalty[host] = self.error_pause_s
        elif status < 500 and not is_overloaded:
            self._penalty[host] = 0.0

    def _is_down(self, host: str, path: str, status: int) -> bool:
        """This part of the site (first two path segments) has only ever answered 502/503/504,
        and another part of the host answered properly since it began to."""
        area = (host, "/".join(path.split(" ", 1)[-1].strip("/").split("/")[:2]))
        counts = self._areas.setdefault(area, [0, 0, 0]) if len(self._areas) < 2000 else self._areas.get(area, [0, 0, 0])
        seq = self._seq[host] = self._seq.get(host, 0) + 1
        if status < 400:
            self._last_ok[host] = seq
        if status not in (502, 503, 504):
            counts[0] += 1  # any real answer, a 401 or 404 included, means this part is alive
            self._down.discard(area)
            return False
        counts[1] += 1
        counts[2] = counts[2] or seq  # when this part first failed
        # Another part answered properly AFTER this one began failing: the server works, this part does not.
        others_work_now = self._last_ok.get(host, 0) > counts[2]
        if counts[0] == 0 and counts[1] >= self.dead_after and others_work_now and len(self._down) < 2000:
            self._down.add(area)  # stays down until it gives a real answer
        return area in self._down

    def _is_spiking(self, history: dict[str, deque], host: str, is_bad: bool) -> bool:
        recent = history.setdefault(host, deque(maxlen=self.spike_window))
        recent.append(is_bad)
        return len(recent) >= max(5, self.spike_window // 2) and sum(recent) / len(recent) >= self.spike_ratio
