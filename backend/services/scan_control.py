"""Cooperative stop control for live scans (cancel + wall-clock deadline).

WHY: ``POST /api/scans/{id}/cancel`` used to write ``cancelled`` into Mongo and
nothing else. A live DAST scan runs as a FastAPI background task that never read
that field, so it kept sending traffic at the target and then overwrote the
cancelled status with its own ``completed``. An operator who hit cancel because
the target was falling over had no way to stop the traffic, and the scan record
lied about it afterwards.

This module is the one place a live scan can be stopped from:

* **Cancel** — the route signals the in-process token; the scan notices at its
  next checkpoint. The token also holds the scan's egress kill switches, so
  in-flight probe requests are refused immediately rather than at the next
  stage boundary.
* **Deadline** — every live scan carries a wall-clock budget
  (``FORTKNOXX_LIVE_SCAN_TIMEOUT_S``, default 3600). Past it the scan stops
  itself and settles as ``timed_out`` instead of running unbounded.
* **Out-of-process cancel** — ``checkpoint`` re-reads the scan document, so a
  cancel served by another worker process is honoured too.

Stopping is cooperative: a checkpoint between stages, plus the kill switch for
requests. A tool process this server started (``utils.scanner_proc``) is
terminated with its children; ZAP, run through its own runner, finishes.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from utils import scanner_lifecycle

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S = 3600.0
_DB_POLL_INTERVAL_S = 5.0


class ScanAborted(RuntimeError):
    """A live scan stopped before finishing its plan.

    ``state`` is the terminal scan state to record: ``cancelled`` or ``timed_out``.
    """

    def __init__(self, state: str, message: str) -> None:
        super().__init__(message)
        self.state = state


@dataclass
class ScanControl:
    """One live scan's stop switch. Created by the scan, signalled by the API."""

    scan_id: str
    timeout_s: float = DEFAULT_TIMEOUT_S
    clock: Callable[[], float] = time.monotonic
    started_at: float = field(default_factory=time.monotonic)
    _cancelled: bool = False
    _reason: str = ""
    _state: str = "cancelled"
    _stops: list[Callable[[], None]] = field(default_factory=list)
    # -inf, so the first checkpoint always reads: a cancel served while the scan
    # was queued must be seen before the first request goes out.
    _last_db_check: float = float("-inf")
    tools: tuple[Any, ...] = ()  # (this scan's process scope, the one before it, deadline timer)

    # -- signalling -------------------------------------------------------
    def cancel(self, reason: str = "the scan was cancelled", state: str = "cancelled") -> None:
        """Stop the scan: refuse further egress now, abort at the next checkpoint."""
        if self._cancelled:
            return
        self._cancelled, self._reason, self._state = True, reason, state
        scanner_lifecycle.stop_scan(self.scan_id)
        for stop in self._stops:
            try:
                stop()
            except Exception:  # noqa: BLE001 — one broken switch must not block the others
                logger.exception("egress kill switch failed for scan %s", self.scan_id)

    def expire(self) -> None:
        """Out of time: stop as ``cancel`` does, and be recorded as timed out."""
        self.cancel(f"the scan exceeded its {self.timeout_s:.0f}s budget", "timed_out")

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def bind(self, stop: Callable[[], None]) -> None:
        """Register a kill switch (``EgressPolicy.stop``). Fires at once if already cancelled."""
        self._stops.append(stop)
        if self._cancelled:
            stop()

    def bind_client(self, client: Any) -> None:
        """Bind the egress policy behind a guarded httpx client, when there is one."""
        from engines.api_testing.http import policy_of

        policy = policy_of(client)
        if policy is not None:
            self.bind(policy.stop)

    # -- checking ---------------------------------------------------------
    def expired(self) -> bool:
        return self.timeout_s > 0 and (self.clock() - self.started_at) >= self.timeout_s

    def remaining_s(self) -> float:
        """Seconds of budget left; ``inf`` when the scan is untimed."""
        if self.timeout_s <= 0:
            return float("inf")
        return max(0.0, self.timeout_s - (self.clock() - self.started_at))

    def stop_reason(self, stage: str = "") -> ScanAborted | None:
        """Why the scan has to stop, or ``None`` while it may go on."""
        if not self._cancelled:
            if not self.expired():
                return None
            self.expire()
        where = f" before {stage}" if stage else ""
        return ScanAborted(self._state, f"{self._reason}{where}")

    def raise_if_stopped(self, stage: str = "") -> None:
        """Raise ``ScanAborted`` when the scan was cancelled or ran out of time."""
        if stop := self.stop_reason(stage):
            raise stop

    async def checkpoint(self, db: Any = None, stage: str = "") -> None:
        """Stage boundary: honour a local or out-of-process stop, else return.

        The database read is rate-limited to one every few seconds, so a scan
        with many short stages does not turn into a polling loop.
        """
        self.raise_if_stopped(stage)
        if db is None or self.clock() - self._last_db_check < _DB_POLL_INTERVAL_S:
            return
        self._last_db_check = self.clock()
        if await _cancelled_in_db(db, self.scan_id):
            self.cancel("the scan was cancelled")
            self.raise_if_stopped(stage)


async def _cancelled_in_db(db: Any, scan_id: str) -> bool:
    """True when another process already marked this scan cancelled."""
    try:
        scan = await db.scans.find_one({"id": scan_id}, {"_id": 0, "status": 1})
    except Exception:  # noqa: BLE001 — a bookkeeping read must not fail the scan
        logger.warning("cancel check failed for scan %s", scan_id, exc_info=True)
        return False
    return bool(scan) and str(scan.get("status") or "") == "cancelled"


_live: dict[str, ScanControl] = {}


def live_scan_timeout_s() -> float:
    """Wall-clock budget for one live scan; ``0`` disables the deadline."""
    raw = os.getenv("FORTKNOXX_LIVE_SCAN_TIMEOUT_S", "")
    try:
        value = float(raw) if raw else DEFAULT_TIMEOUT_S
    except ValueError:
        return DEFAULT_TIMEOUT_S
    return max(0.0, value)


def register(scan_id: str, *, timeout_s: float | None = None) -> ScanControl:
    """Create and publish this scan's control; replaces any stale entry."""
    control = ScanControl(
        scan_id=scan_id, timeout_s=live_scan_timeout_s() if timeout_s is None else timeout_s
    )
    _live[scan_id] = control
    _track_tools(control)
    return control


def _track_tools(control: ScanControl) -> None:
    """Tools started by this scan from here on are stopped with it, also mid-stage."""
    previous = scanner_lifecycle.current_scope()
    scope = scanner_lifecycle.enter(control.scan_id)
    timer = None
    if control.timeout_s > 0:
        timer = threading.Timer(control.timeout_s, control.expire)
        timer.daemon = True
        timer.start()
    control.tools = (scope, previous, timer)


def release(scan_id: str) -> None:
    control = _live.pop(scan_id, None)
    if control is None or not control.tools:
        return
    scope, previous, timer = control.tools
    if timer is not None:
        timer.cancel()
    scanner_lifecycle.leave(scope, previous)


def request_cancel(scan_id: str, reason: str = "the scan was cancelled") -> bool:
    """Signal a running scan in this process. ``False`` when none is registered."""
    control = _live.get(scan_id)
    if control is None:
        scanner_lifecycle.stop_scan(scan_id)  # a repository scan this process is running
        return False
    control.cancel(reason)
    return True


def active_scan_ids() -> list[str]:
    return sorted(_live)


async def sleep_or_stop(control: ScanControl, seconds: float) -> None:
    """Sleep, but no longer than the remaining budget, then re-check."""
    await asyncio.sleep(min(seconds, control.remaining_s()))
    control.raise_if_stopped()
