"""How many scanners one scan runs side by side.

WHY: one after another, a single slow tool used up the time of all the rest.
All at once, Semgrep and Trivy would run a small machine out of memory.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

_ENV = "FORTKNOXX_SCANNER_CONCURRENCY"
_HEAVY = frozenset({"semgrep", "njsscan", "trivy", "grype", "checkov", "kics", "spotbugs", "cross_file"})
# These write into the checkout (or, CodeQL, take the whole machine): nothing runs beside them.
_ALONE = frozenset({"codeql", "eslint", "gosec", "horusec", "pyre"})


def _default_capacity() -> int:
    """Half the cores, bounded by 2 GB each, shared by the scans one worker runs at once."""
    cores = os.cpu_count() or 2
    gigabytes = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 2**30
    scans = os.environ.get("FORTKNOXX_SCAN_WORKERS", "2")
    per_scan = min(cores // 2, gigabytes // 2) // max(int(scans) if scans.isdigit() else 2, 1)
    return min(max(per_scan, 3), 8)  # 3: a heavy tool and a light one can always run together


def configured_concurrency() -> int:
    raw = os.environ.get(_ENV, "").strip()
    if not raw:
        return _default_capacity()
    try:
        return min(max(int(raw), 1), 32)
    except ValueError as exc:
        raise OSError(f"{_ENV} must be a number, not {raw!r}") from exc


class Slots:
    """A semaphore where a heavy tool takes two places and a lone one takes them all."""

    def __init__(self, capacity: int) -> None:
        self.capacity = self._free = capacity
        self._changed = asyncio.Condition()

    def weight(self, scanner: str) -> int:
        wanted = self.capacity if scanner in _ALONE else 2 if scanner in _HEAVY else 1
        return min(wanted, self.capacity)

    @asynccontextmanager
    async def hold(self, scanner: str) -> AsyncIterator[None]:
        weight = self.weight(scanner)
        async with self._changed:
            await self._changed.wait_for(lambda: self._free >= weight)
            self._free -= weight
        try:
            yield
        finally:
            self._free += weight  # before any await: a cancel must not lose the places
            async with self._changed:
                self._changed.notify_all()
