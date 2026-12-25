"""Declarative description of one scanner in the repository scan pipeline."""

from __future__ import annotations

import asyncio
import inspect
import shutil
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from .tracking import ScanContext

# Scanners that had no timeout of their own before the pipeline existed get
# this one; the whole scan is still bounded by the total scan timeout.
DEFAULT_TIMEOUT_S = 1800


@dataclass(frozen=True)
class ScannerSpec:
    """One scanner: how to tell if it is on, can run, and how to run it.

    ``flag`` is the ``ScannerSettings`` attribute that enables it (None means
    always on). ``timeout`` None means the AI/runtime scanner timeout from
    scan limits. ``precondition`` returns a skip reason when the scan lacks
    context the scanner needs (a base URL, an API key), so the skip is
    recorded instead of silently returning nothing.
    """

    name: str
    flag: str | None
    run: Callable[[ScanContext], Awaitable[list]]
    timeout: int | None = DEFAULT_TIMEOUT_S
    available: Callable[[], Any] | None = None
    precondition: Callable[[ScanContext], str | None] | None = None
    installed: Callable[[], bool] | None = None

    def enabled(self, ctx: ScanContext) -> bool:
        return self.flag is None or bool(getattr(ctx.settings, self.flag, False))

    def timeout_for(self, ctx: ScanContext) -> int:
        return self.timeout if self.timeout is not None else int(ctx.limits.ai_scanner_timeout)

    async def cannot_run(self) -> tuple[bool, str | None]:
        """``(installed, why_broken)``. A tool that is there but fails its check is broken, not absent."""
        try:
            if await self.is_available():
                return True, None
            found = self.installed or (lambda: shutil.which(self.name.replace("_", "-")) is not None)
            if await asyncio.to_thread(found):
                return True, f"{self.name} is installed but does not run"
        except Exception as exc:  # noqa: BLE001 - recorded as the scanner's failure
            return True, f"Could not check whether {self.name} can run: {exc}"
        return False, None

    async def is_available(self) -> bool:
        if self.available is None:
            return True
        if inspect.iscoroutinefunction(self.available):
            return bool(await self.available())
        # Module-level probes shell out (``--version``); keep them off the loop.
        return bool(await asyncio.to_thread(self.available))


def instance_available(factory: Callable[[], Any]) -> Callable[[], Awaitable[bool]]:
    """Availability probe for class-based scanners exposing ``async is_available()``."""

    async def probe() -> bool:
        return bool(await factory().is_available())

    return probe
