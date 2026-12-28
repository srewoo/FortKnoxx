"""The record of one live scan while it runs.

Findings are stored as each stage finishes, so a cancel, a deadline or a crash
loses at most the stage that was running.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any, NoReturn

from engines.api_testing.ledger import RequestLedger
from engines.triage.evidence_gate import apply_evidence_gate
from engines.triage.evidence_gate import enabled as evidence_gate_enabled
from engines.triage.validation_gate import apply_validation_gate
from scanners.problems import start_collecting
from services.live_counts import finding_counts
from services.live_fingerprint import earlier_decisions, remember
from services.live_outcome import FAILED, NOT_RUN, PARTIAL, StageOutcome, add_problems, as_outcome
from services.live_rerun import EarlierAttempt
from services.scan_control import ScanAborted, ScanControl
from utils.scanner_lifecycle import ScanProcessesStopped

logger = logging.getLogger(__name__)

Work = Callable[[], Awaitable[StageOutcome | list[dict[str, Any]]]]

# Stages that create and change objects: stopped part way, they cannot clean up.
_WRITING = frozenset({"AccessSuite", "WriteAccessProbe"})
_CUT_SHORT = "The scan was stopped while this check was running."


class LiveRun:
    def __init__(
        self, db: Any, scan_id: str, repo_id: str, control: ScanControl, ledger: RequestLedger
    ) -> None:
        self.db, self.scan_id, self.repo_id = db, scan_id, repo_id
        self.control, self.request_ledger = control, ledger
        self.runs: list[dict[str, Any]] = []
        self.findings: list[dict[str, Any]] = []
        self.warnings: list[str] = []
        self.access_suite: dict[str, Any] | None = None
        self.injection: dict[str, Any] | None = None  # ADR-026: what the injection proofs did, class by class
        self.written: list[str] = []  # paths sent a write request, filled by TargetHealth
        self._decisions: list[dict[str, Any]] = []
        self._earlier = EarlierAttempt(db, scan_id, repo_id)

    async def start(self) -> None:
        """Read earlier decisions and what a first attempt of this scan stored."""
        self._decisions = await earlier_decisions(self.db, self.repo_id)
        self.findings = await self._earlier.load()
        scan = await self.db.scans.find_one({"id": self.scan_id}, {"_id": 0, "warnings": 1}) or {}
        self.warnings = list(scan.get("warnings") or [])  # data a first attempt left is still there

    async def stage(self, name: str, label: str, work: Work) -> None:
        """Run one engine. Its failure is recorded and the others still run; a stop ends the scan."""
        await self.control.checkpoint(self.db, label)
        started, written = time.monotonic(), len(self.written)
        problems = start_collecting()
        try:
            outcome = as_outcome(await work())
        except (asyncio.CancelledError, ScanAborted):
            self._cut_short(name, written)
            raise
        except Exception as exc:  # noqa: BLE001 - one engine must not cost the scan the others' results
            if self._stopping():  # the kill switch refusing a request ends a stage like this
                if not isinstance(exc, ScanProcessesStopped):  # perhaps a real bug
                    logger.warning(
                        "%s raised while live scan %s was stopping", name, self.scan_id, exc_info=exc
                    )
                self._cut_short(name, written)
                self._abort(label)
            outcome = self._crashed(name, exc)
        add_problems(name, outcome, problems)
        if self._stopping():
            outcome.worsen(PARTIAL, "The scan was stopped before this check finished.")
            outcome.warnings += self._left_data(name, written)
            if name == "AccessSuite" and self.access_suite is not None:  # its summary is of a cut run
                self.access_suite = {**self.access_suite, "status": PARTIAL, "reason": outcome.reason}
        await self.keep(outcome.findings)
        self.record(name, outcome, int((time.monotonic() - started) * 1000))
        if self._stopping():
            self._abort(label)
        await self.save_progress()

    def _stopping(self) -> bool:
        return self.control.cancelled or self.control.expired()

    def _abort(self, label: str) -> NoReturn:
        try:
            self.control.raise_if_stopped()
        except ScanAborted as stop:
            raise ScanAborted(stop.state, f"{stop} while {label} was running") from None
        raise RuntimeError("asked to stop a scan that was not stopped")

    def _crashed(self, name: str, exc: Exception) -> StageOutcome:
        logger.error("%s failed in live scan %s", name, self.scan_id, exc_info=exc)
        reason = f"{name} failed with an error ({type(exc).__name__})."
        if name == "AccessSuite":
            self.access_suite = {"status": FAILED, "reason": reason}
        return StageOutcome(status=FAILED, reason=reason)

    def _cut_short(self, name: str, written: int) -> None:
        warnings = self._left_data(name, written)
        self.record(name, StageOutcome(status=PARTIAL, reason=_CUT_SHORT, warnings=warnings))
        if name == "AccessSuite":
            self.access_suite = {"status": PARTIAL, "reason": _CUT_SHORT}

    def _left_data(self, name: str, written: int) -> list[str]:
        paths = sorted(set(self.written[written:])) if name in _WRITING else []
        if not paths:
            return []
        return [
            f"The scan was stopped while {name} was running. Test data or changes may be left on the target; "
            f"it had sent write requests to: {', '.join(paths[:20])}."
        ]

    def record(self, name: str, outcome: StageOutcome, duration_ms: int = 0) -> None:
        entry = {"name": name, "status": outcome.status, "duration_ms": duration_ms,
                 "findings_count": len(outcome.findings), **outcome.extra}  # fmt: skip
        if outcome.reason:
            entry["error"] = outcome.reason
        if outcome.warnings:
            entry["warnings"] = outcome.warnings
            self.warnings += outcome.warnings
        self.runs.append(entry)

    def not_run(self, name: str, reason: str) -> None:
        self.record(name, StageOutcome(status=NOT_RUN, reason=reason))

    async def keep(self, findings: list[dict[str, Any]]) -> None:
        if not findings:
            return
        gated = apply_validation_gate(findings)
        if evidence_gate_enabled():
            apply_evidence_gate(gated)  # tags info-only alerts as needs_review in place
        stamped = [
            {**f, "id": f.get("id") or str(uuid.uuid4()), "repo_id": self.repo_id, "scan_id": self.scan_id,
             "created_at": datetime.now(UTC)}
            for f in gated
        ]  # fmt: skip
        remember(stamped, self._decisions, self.request_ledger.templatize)
        replaced = await self._earlier.take_over(stamped)
        await self.db.vulnerabilities.insert_many(stamped)
        self.findings = [f for f in self.findings if f["id"] not in replaced] + stamped

    async def settle_earlier(self, completed: bool, *, login_shown: bool) -> None:
        """Only an attempt that ran to its end, as a user shown to be signed in, can say a finding is gone."""
        if completed and login_shown:
            gone = await self._earlier.drop_unseen()
            self.findings = [f for f in self.findings if f["id"] not in gone]
        elif kept := self._earlier.unseen():
            why = "could not show that the test user's login works" if completed else "did not finish"
            self.warnings.append(
                f"{kept} finding(s) from an earlier attempt of this scan are kept: this attempt {why}, "
                "so it could not check them again."
            )

    def counts(self) -> dict[str, Any]:
        counts: dict[str, Any] = dict(finding_counts(self.findings))
        if self.warnings:
            counts["warnings"] = list(dict.fromkeys(self.warnings))
        if self.access_suite is not None:
            counts["access_suite"] = self.access_suite
        if self.injection is not None:
            counts["injection_proofs"] = self.injection
        return counts

    async def save_progress(self) -> None:
        # A process that is killed gets no chance to write an ending: the counts must already be right.
        await self.db.scans.update_one({"id": self.scan_id}, {"$set": self.counts()})
