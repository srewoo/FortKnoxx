"""How each part of a live scan ended, and what that makes the scan's own ending.

A stage is ``completed`` only when it ran to its end. Engines report anything
else with ``status`` / ``reason`` / ``warnings`` on their result, or through
``scanners.problems``; a result without those keys counts as completed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from services.stage_runs import COVERAGE, write_probe_run

COMPLETED, PARTIAL, FAILED, NOT_RUN = "completed", "partial", "failed", "not_run"
_RANK = {COMPLETED: 0, PARTIAL: 1, NOT_RUN: 2, FAILED: 3}

NOTHING_TESTED = (
    "nothing was tested: no routes are known for this target. Scan the repository or import an OpenAPI "
    "description, HAR file or Postman collection, then run the live test again."
)
_MISSING_TOOL = ("not installed", "binary not found")


@dataclass
class StageOutcome:
    findings: list[dict[str, Any]] = field(default_factory=list)
    status: str = COMPLETED
    reason: str = ""
    warnings: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def worsen(self, status: str, reason: str) -> None:
        """Take ``status`` when it is worse than the current one."""
        if _RANK[status] > _RANK[self.status]:
            self.status, self.reason = status, reason
        elif status == self.status and not self.reason:
            self.reason = reason


def as_outcome(result: StageOutcome | list[dict[str, Any]]) -> StageOutcome:
    return result if isinstance(result, StageOutcome) else StageOutcome(list(result))


def read_engine_status(outcome: StageOutcome, result: Mapping[str, Any]) -> StageOutcome:
    """Apply the ``status`` / ``reason`` / ``warnings`` an engine put on its result."""
    status = str(result.get("status") or "")
    if status in _RANK:
        outcome.worsen(status, str(result.get("reason") or ""))
    outcome.warnings += [str(w) for w in result.get("warnings") or []]
    return outcome


def scanner_status(outcome: StageOutcome, last_status: str) -> StageOutcome:
    """A scanner object that records "completed", "skipped: why" or "failed: why"."""
    status, _, reason = last_status.partition(": ")
    status = NOT_RUN if status in ("skipped", "unavailable") else status
    outcome.worsen(status if status in _RANK else FAILED, reason)
    return outcome


def add_problems(name: str, outcome: StageOutcome, problems: list[str]) -> None:
    """What a wrapper reported through ``scan_problem``: the stage did not run to its end."""
    if not problems:
        return
    if any(marker in p.lower() for p in problems for marker in _MISSING_TOOL) and not outcome.findings:
        outcome.status, outcome.reason = NOT_RUN, f"{name} is not installed, so its checks did not run."
        return
    outcome.worsen(
        PARTIAL if outcome.findings else FAILED, f"{name} did not run to the end: {problems[0][:200]}"
    )


def fuzzer_outcome(run: Mapping[str, Any]) -> StageOutcome:
    """Schemathesis: one run per test user, and each says whether it happened."""
    executability = run.get("executability") or {}
    outcome = StageOutcome(list(run.get("findings") or []), extra={"executability": executability})
    broken = sorted(n for n, v in executability.items() if v.get("status") == "error")
    if broken:
        status = FAILED if len(broken) == len(executability) else PARTIAL
        outcome.worsen(status, f"API fuzzing did not run for: {', '.join(broken)}.")
    return read_engine_status(outcome, run)


def access_outcome(access: Mapping[str, Any]) -> StageOutcome:
    """The access suite's status and warnings, taken from its summary."""
    summary = access.get("summary") or {}
    outcome = StageOutcome(list(access.get("findings") or []))
    skipped = str(summary.get("skipped") or "")
    errored = summary.get("tests_errored") or []
    if skipped:
        outcome.worsen(
            NOT_RUN, NOTHING_TESTED if skipped == "no known routes" else f"The access tests {skipped}."
        )
    elif summary.get("tests_run") == 0:
        outcome.worsen(
            NOT_RUN, "nothing was tested: the access tests found no case to try on the known routes."
        )
    elif not errored and summary.get("tests_run") and summary.get("tests_skipped") == summary["tests_run"]:
        outcome.worsen(
            NOT_RUN,
            f"nothing was tested: none of the {summary.get('tests_run')} access tests got a working starting "
            "request. Check the test users' logins and the known routes.",
        )
    if errored:
        outcome.worsen(PARTIAL, f"{len(errored)} access test(s) failed to run.")
    outcome.warnings += _left_behind(summary)
    if inconclusive := summary.get("inconclusive"):
        outcome.warnings.append(f"{len(inconclusive)} access test(s) could not decide either way.")
    # What was not decided, not run or left on the target goes to the scan's ledger whole.
    outcome.extra.update({k: summary[k] for k in COVERAGE if summary.get(k)})
    read_engine_status(outcome, summary)
    return read_engine_status(outcome, access)


def write_probe_outcome(probe: Any, findings: list[dict[str, Any]], client: Any) -> StageOutcome:
    """The write probe's own report: what it could not do and what it left on the target."""
    entry = write_probe_run(probe, findings, client)
    extra = {"test_data_left_at": entry["test_data_left_at"]} if entry.get("test_data_left_at") else {}
    outcome = StageOutcome(findings, extra=extra, warnings=list(entry.get("warnings") or []))
    if entry["status"] in _RANK and entry["status"] != COMPLETED:
        outcome.worsen(entry["status"], str(entry.get("error") or ""))
    return outcome


def _left_behind(summary: Mapping[str, Any]) -> list[str]:
    warnings = []
    left = [*(summary.get("test_data_left_at") or []), *(summary.get("canary_survivors") or [])]
    if left:
        places = ", ".join(str(p) for p in left)
        warnings.append(f"Test data was left on the target and should be removed: {places}")
    if failed := summary.get("canary_cleanup_failed"):
        warnings.append(f"{failed} marked test object(s) could not be deleted from the target.")
    return warnings


def ending(runs: list[dict[str, Any]], health: tuple[str | None, str]) -> tuple[str, str]:
    """``(scan status, why)``. ``runs`` are the ledger's stage entries."""
    verdict, why = health
    if verdict == FAILED:
        return FAILED, why
    unfinished = [r for r in runs if r["status"] != COMPLETED]
    if not unfinished:
        return COMPLETED, ""
    ran = any(r["status"] in (COMPLETED, PARTIAL) for r in runs)
    nothing = next(
        (r["error"] for r in unfinished if str(r.get("error", "")).startswith("nothing was tested")), ""
    )
    listed = "; ".join(
        f"{r['name']} ({str(r.get('error') or r['status']).rstrip('.')})" for r in unfinished[:5]
    )
    return (PARTIAL if ran else FAILED), why or nothing or f"Some checks did not run to the end: {listed}."
