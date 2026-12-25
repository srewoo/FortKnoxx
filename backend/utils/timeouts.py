"""Run a coroutine under a time limit that also covers the tools it starts."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable
from typing import TypeVar

from utils.scanner_lifecycle import scanner_scope

logger = logging.getLogger(__name__)

T = TypeVar("T")


async def run_with_timeout(
    coro: Awaitable[T], timeout_seconds: float, name: str = "operation", default_return: T | None = None
) -> T | None:
    """``default_return`` on timeout or failure, with every tool it started stopped."""
    async with scanner_scope():
        try:
            return await asyncio.wait_for(coro, timeout=timeout_seconds)
        except TimeoutError:
            logger.warning("%s timed out after %ss", name, timeout_seconds)
            return default_return
        except Exception as exc:  # noqa: BLE001 - the caller asked for a default instead
            logger.error("%s failed: %s", name, exc)
            return default_return
