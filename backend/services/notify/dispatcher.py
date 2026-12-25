"""Runs in the API process when the feature is on: while this process holds the
lease it sends queued deliveries and runs the periodic jobs."""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from services.notify import enabled, lease, periodic, queue, reconcile
from services.notify.jira import sync
from services.notify.outbound import Outbound
from services.notify.senders import build_senders
from services.notify.worker import Worker

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Job:
    name: str
    every_s: float
    run: Callable[[Any], Awaitable[Any]]  # takes the unscoped database


def periodic_jobs() -> list[Job]:
    return [
        Job("recover-lost", 30, queue.recover_expired),
        Job("expire-held", 3600, queue.expire_held),
        Job("reconcile", 15, reconcile.run),
        Job("risk-expiry", 3600, periodic.expiring_risks),
        Job("jira-sync", 60, sync.run),
    ]


class Dispatcher:
    def __init__(
        self,
        raw: Any,
        *,
        worker: Worker,
        jobs: list[Job],
        owner: str | None = None,
        slots: int = 4,
        renew_s: float = 20.0,
        idle_s: float = 1.0,
    ) -> None:
        self.raw, self.worker, self.jobs = raw, worker, jobs
        self.owner = owner or f"{socket.gethostname()}:{os.getpid()}:{secrets.token_hex(4)}"
        self.slots, self.renew_s, self.idle_s = slots, renew_s, idle_s
        self._work: list[asyncio.Task] = []
        self._leader: asyncio.Task | None = None

    @property
    def leading(self) -> bool:
        return bool(self._work)

    async def start(self) -> None:
        self._leader = asyncio.create_task(self._lead())

    async def stop(self) -> None:
        if self._leader:
            self._leader.cancel()
            await asyncio.gather(self._leader, return_exceptions=True)
        was_leading = self.leading
        await self._stand_down()
        if was_leading:
            await lease.release(self.raw, self.owner)

    async def _stand_down(self) -> None:
        """An interrupted send is picked up again when its delivery lease runs out."""
        work, self._work = self._work, []
        for task in work:
            task.cancel()
        await asyncio.gather(*work, return_exceptions=True)

    async def _lead(self) -> None:
        while True:
            try:
                held = await lease.acquire(self.raw, self.owner)
            except Exception:
                logger.exception("Could not renew the notification lease; not sending until it works")
                held = False
            if held and not self._work:
                self._work = [asyncio.create_task(self._slot()) for _ in range(self.slots)]
                self._work += [asyncio.create_task(self._repeat(job)) for job in self.jobs]
            elif not held:
                await self._stand_down()
            await asyncio.sleep(self.renew_s)

    async def _slot(self) -> None:
        while True:
            try:
                worked = await self.worker.run_once()
            except Exception:
                logger.exception("A notification delivery slot failed")
                worked = False
            if not worked:
                await asyncio.sleep(self.idle_s)

    async def _repeat(self, job: Job) -> None:
        while True:
            try:
                await job.run(self.raw)
            except Exception:
                logger.exception("Notification job %s failed", job.name)
            await asyncio.sleep(job.every_s)


async def start_dispatcher(raw: Any) -> Dispatcher | None:
    """None while the feature is off: nothing is created and nothing runs."""
    if not enabled():
        return None
    await queue.ensure_indexes(raw)
    dispatcher = Dispatcher(raw, worker=Worker(raw, build_senders(Outbound(), raw)), jobs=periodic_jobs())
    await dispatcher.start()
    return dispatcher
