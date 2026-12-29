"""Run one job of the browser runner and watch for the scan being stopped."""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path

from engines.api_testing.egress import EgressPolicy
from services.scanner_broker import BrokerError, ScannerBrokerClient

logger = logging.getLogger(__name__)


class JobStopped(Exception):
    """The scan was stopped while the browser ran."""


def write_job(job_dir: Path, body: str) -> None:
    """Owner-only: the file carries passwords or session tokens."""
    descriptor = os.open(job_dir / "job.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(body)


async def run_job(
    broker: ScannerBrokerClient, profile: str, job_dir: Path, policy: EgressPolicy, timeout_s: int
) -> bool:
    """True when the broker's time limit ended it. Raises ``JobStopped`` and ``BrokerError``."""
    task = asyncio.create_task(broker.run(profile, job_dir, ["/job"], timeout_s=timeout_s))
    try:
        while not task.done():
            await asyncio.wait({task}, timeout=0.5)
            if policy.stopped:
                raise JobStopped
        return task.result().timed_out
    finally:
        if not task.done():
            task.cancel()
            await _stop(broker, profile, job_dir)


async def _stop(broker: ScannerBrokerClient, profile: str, job_dir: Path) -> None:
    try:
        await broker.stop(profile, job_dir)
    except BrokerError as exc:  # the broker's own timeout still ends it
        logger.error("the browser container of %s was not stopped: %s", job_dir.name, exc)
