"""Politeness towards the target: a steady pace, a pause when it struggles, a stop when it is gone."""

from __future__ import annotations

import asyncio
import time

_STRUGGLING = frozenset({429, 502, 503, 504})
_LOST_AFTER = 10


class Limiter:
    def __init__(self, per_second: float) -> None:
        self._gap = 1.0 / per_second
        self._next = 0.0
        self._pause = 0.0
        self._failures = 0

    @property
    def lost(self) -> bool:
        return self._failures >= _LOST_AFTER

    async def wait(self) -> None:
        now = time.monotonic()
        start = max(now, self._next)
        self._next = start + self._gap + self._pause
        await asyncio.sleep(start - now)

    def answered(self, status: int) -> None:
        self._failures = 0
        self._pause = min(30.0, self._pause * 2 or 1.0) if status in _STRUGGLING else 0.0

    def failed(self) -> None:
        self._failures += 1
