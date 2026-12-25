"""Runs queued scans, inside the API process or as a process of its own.

FORTKNOXX_SCAN_WORKERS=2   scans the API process runs at the same time (0 = none)
python -m services.scan_worker   a separate worker for the same database
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

from services import scan_queue
from services.scan_jobs import finish_orphans, report_given_up, run_job
from services.scan_pipeline.schedule import configured_concurrency

logger = logging.getLogger(__name__)

_IDLE_S = 1.0
_RENEW_S = 30.0
_CLEANUP_S = 60.0


def configured_workers() -> int:
    raw = os.environ.get("FORTKNOXX_SCAN_WORKERS", "2")
    try:
        return min(max(int(raw), 0), 32)
    except ValueError as exc:
        raise OSError(f"FORTKNOXX_SCAN_WORKERS must be a number, not {raw!r}") from exc


class ScanWorker:
    def __init__(self, db: Any, *, slots: int, renew_s: float = _RENEW_S, idle_s: float = _IDLE_S) -> None:
        self.db, self.slots, self.renew_s, self.idle_s = db, slots, renew_s, idle_s
        self.name = scan_queue.worker_name()
        self._tasks: list[asyncio.Task] = []

    async def start(self) -> None:
        configured_concurrency()  # a bad setting stops the start, not every scan
        await scan_queue.ensure_indexes(self.db)
        await self._requeue(starting=True)
        loops = [self._forever(self._work, self.idle_s) for _ in range(self.slots)]
        loops.append(self._forever(self._clean, _CLEANUP_S))
        self._tasks = [asyncio.create_task(loop) for loop in loops]
        logger.info("Scan worker %s runs up to %d scans at a time", self.name, self.slots)

    async def stop(self) -> None:
        """Interrupted scans go back to the queue and start again with the next worker."""
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _forever(self, step: Any, pause_s: float) -> None:
        while True:
            try:
                busy = await step()
            except Exception:  # a database hiccup must not end the worker
                logger.exception("Scan worker step failed; trying again")
                busy = False
            if not busy:
                await asyncio.sleep(pause_s)

    async def _clean(self) -> bool:
        await self._requeue()
        await finish_orphans(self.db)
        return False

    async def _requeue(self, *, starting: bool = False) -> None:
        for scan in await scan_queue.requeue_abandoned(self.db, self.name, starting=starting):
            await report_given_up(self.db, scan)

    async def _work(self) -> bool:
        scan = await scan_queue.claim(self.db, self.name)
        if scan is None:
            return False
        await self._run(scan)
        return True

    async def _run(self, scan: dict[str, Any]) -> None:
        job = asyncio.create_task(run_job(self.db, scan))
        stopped = False
        try:
            while not (await asyncio.wait({job}, timeout=self.renew_s))[0]:
                # Cancelled once: a second cancel would interrupt storing what was found.
                if not stopped and not await self._still_ours(scan):
                    logger.info("Scan %s was cancelled or taken over; stopping it", scan["id"])
                    stopped = job.cancel()
            await asyncio.gather(job, return_exceptions=True)
        except asyncio.CancelledError:
            job.cancel()
            await asyncio.gather(job, return_exceptions=True)
            await scan_queue.give_back(self.db, scan, self.name)
            raise
        if not job.cancelled() and job.exception():
            logger.error("Scan %s crashed", scan["id"], exc_info=job.exception())

    async def _still_ours(self, scan: dict[str, Any]) -> bool:
        try:
            return await scan_queue.renew(self.db, scan, self.name)
        except Exception as exc:  # noqa: BLE001 - the lease outlives a short database outage
            logger.warning("Could not renew the lease of scan %s: %s", scan["id"], exc)
            return True


async def _main() -> None:
    import signal

    from api.lifespan import bind_services, create_mongo, require_database

    client, db = create_mongo()
    await require_database(db)
    await bind_services(client, db)
    worker = ScanWorker(db, slots=max(configured_workers(), 1))
    await worker.start()
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    await stop.wait()
    await worker.stop()
    client.close()


if __name__ == "__main__":
    from pathlib import Path

    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[1] / ".env")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    asyncio.run(_main())
