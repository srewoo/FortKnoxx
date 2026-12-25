"""Each scanner's result is stored as soon as that scanner finishes.

WHY: one write at the very end meant a timeout, a cancel or a dead worker lost
everything. Findings are stored as the aggregator shapes them (secrets masked),
never as the tool printed them. A scanner counts only once its "done" record is
there, so half-written findings are ignored.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from services import sbom_store, scan_queue

from .tracking import ScanContext

logger = logging.getLogger(__name__)

COLLECTION = "scan_checkpoints"
BUCKETS = ("vulnerabilities", "quality_issues", "compliance_issues")
# Its package list is not stored, so a later attempt has to run it again.
_RUN_AGAIN = frozenset({"syft"})

Normalise = Callable[[str, list], dict[str, list[dict]]]


@dataclass
class Saved:
    """One finished scanner, read back."""

    detail: dict[str, Any]
    findings: dict[str, list[dict]] = field(default_factory=lambda: {bucket: [] for bucket in BUCKETS})

    def add_to(self, aggregator: Any) -> None:
        for bucket in BUCKETS:
            getattr(aggregator, bucket).extend(self.findings[bucket])


async def load(db: Any, scan_id: str) -> tuple[dict | None, dict[str, Saved]]:
    """``(plan, finished scanners)``; no plan means the scan never reached its scanners."""
    rows = await db[COLLECTION].find({"scan_id": scan_id}, {"_id": 0}).to_list(None)
    plan = next((row for row in rows if row["kind"] == "plan"), None)
    if plan:
        plan["changes"] = [row["change"] for row in rows if row["kind"] == "change"]
    saved = {row["scanner"]: Saved(row["detail"]) for row in rows if row["kind"] == "done"}
    for row in sorted((r for r in rows if r["kind"] == "finding"), key=lambda r: r["n"]):
        if row["scanner"] in saved:
            saved[row["scanner"]].findings[row["bucket"]].append(row["finding"])
    return plan, saved


async def delete(db: Any, scan_id: str) -> None:
    """Never raises: the scan's result is stored already, and the worker sweeps leftovers."""
    try:
        await db[COLLECTION].delete_many({"scan_id": scan_id})
    except Exception:  # must not turn a finished scan into a failed one
        logger.exception("Could not remove the stored scanner results of scan %s", scan_id)


class Checkpoint:
    def __init__(self, db: Any, ctx: ScanContext, commit: str | None, normalise: Normalise) -> None:
        self.db, self.ctx, self.commit, self.normalise = db, ctx, commit, normalise

    async def start(self, expected: list[str]) -> None:
        """Record what this attempt will run, and take over what an earlier one finished."""
        _, saved = await load(self.db, self.ctx.scan_id)
        stored = await self.db[COLLECTION].find_one({"scan_id": self.ctx.scan_id, "kind": "plan"})
        if stored and (not self.commit or stored.get("commit") != self.commit):
            await delete(self.db, self.ctx.scan_id)  # other code: nothing of it can be reused
            saved = {}
        self.ctx.restored = {
            name: found
            for name, found in saved.items()
            if name in expected and name not in _RUN_AGAIN and found.detail.get("status") == "success"
        }
        for kind in ("plan", "change"):
            await self.db[COLLECTION].delete_many({"scan_id": self.ctx.scan_id, "kind": kind})
        # Changes first: a plan without them would read as a scan of the whole repository.
        await self._insert("change", [{"change": change} for change in self.ctx.changes])
        await self._insert("plan", [{"expected": expected, "required": list(self.ctx.required)}])

    async def save(self, scanner: str, results: list) -> None:
        """Raises ScanTakenAway once the scan is cancelled or another worker's."""
        await scan_queue.write(self.db, self.ctx.scan_id, {"progress_at": time.time()})
        detail = self.ctx.report.scanner_details.get(scanner)
        if detail is None:
            return
        try:
            await self._store(scanner, detail, results)
            if scanner == "syft" and not self.ctx.changes:  # the list is not part of the findings
                await sbom_store.save(self.db, self.ctx.repo_id, self.ctx.scan_id, self.ctx.cyclonedx)
        except Exception:  # the scan itself still has the results
            logger.exception("Could not store what %s found; an early end would lose it", scanner)

    async def _store(self, scanner: str, detail: dict, results: list) -> None:
        await self.db[COLLECTION].delete_many({"scan_id": self.ctx.scan_id, "scanner": scanner})
        rows = [
            {"scanner": scanner, "bucket": bucket, "n": number, "finding": finding}
            for bucket, found in self.normalise(scanner, results).items()
            for number, finding in enumerate(found)
        ]
        await self._insert("finding", rows)
        await self._insert("done", [{"scanner": scanner, "detail": detail}])

    async def _insert(self, kind: str, rows: list[dict]) -> None:
        common = {"scan_id": self.ctx.scan_id, "repo_id": self.ctx.repo_id, "commit": self.commit}
        if rows:
            await self.db[COLLECTION].insert_many([{**common, "kind": kind, **row} for row in rows])
