"""Canonical scan state machine (SIE spec §7.7).

WHY: scans used to finish as ``completed`` even when core scanners crashed,
because every wrapper swallowed its own errors and returned ``[]``. A scan
where Semgrep died looked identical to a clean one and passed the CI gate.
This module owns the legal states, the legacy-name mapping, and the single
rule that turns per-scanner outcomes into a terminal status:

  * every attempted scanner succeeded            -> COMPLETED
  * some scanner errored / timed out, or a
    scanner the scan *requires* did not run      -> PARTIAL
  * no scanning engine produced a result         -> FAILED

A PARTIAL scan keeps its findings but can never be reported as clean.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import StrEnum
from typing import Any

from utils.checkout_links import failures


class ScanState(StrEnum):
    QUEUED = "queued"
    VALIDATING = "validating"
    ASSIGNED = "assigned"
    RUNNING = "running"
    NORMALIZING = "normalizing"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


TERMINAL_STATES: frozenset[ScanState] = frozenset(
    {ScanState.COMPLETED, ScanState.PARTIAL, ScanState.FAILED, ScanState.CANCELLED, ScanState.TIMED_OUT}
)

_ENDINGS = {ScanState.CANCELLED, ScanState.FAILED, ScanState.TIMED_OUT}
_TRANSITIONS: dict[ScanState, frozenset[ScanState]] = {
    ScanState.QUEUED: frozenset({ScanState.VALIDATING, ScanState.ASSIGNED, ScanState.RUNNING, *_ENDINGS}),
    ScanState.VALIDATING: frozenset({ScanState.ASSIGNED, ScanState.RUNNING, *_ENDINGS}),
    ScanState.ASSIGNED: frozenset({ScanState.RUNNING, ScanState.QUEUED, *_ENDINGS}),
    ScanState.RUNNING: frozenset({ScanState.NORMALIZING, ScanState.COMPLETED, ScanState.PARTIAL, *_ENDINGS}),
    ScanState.NORMALIZING: frozenset({ScanState.COMPLETED, ScanState.PARTIAL, *_ENDINGS}),
}

# Values written by older code paths, kept readable for existing documents.
_LEGACY: dict[str, ScanState] = {
    "pending": ScanState.QUEUED,
    "started": ScanState.QUEUED,
    "scanning": ScanState.RUNNING,
    "in_progress": ScanState.RUNNING,
    "timeout": ScanState.TIMED_OUT,
    "completed_with_warnings": ScanState.PARTIAL,
}

# Every stored value that means "still going". "pending" is left out: on a
# repository it means "never scanned".
ACTIVE_STATUSES: tuple[str, ...] = (
    *(s.value for s in ScanState if s not in TERMINAL_STATES),
    *(name for name, state in _LEGACY.items() if state not in TERMINAL_STATES and name != "pending"),
)

# The tracked runner's own words for a failed install check; also in older reports.
NOT_INSTALLED = "Scanner not available/installed"
# Every repository scan promises code and secret scanning, with or without a profile.
_BASELINE = ("semgrep", "gitleaks")


# FortKnoxx's own narrow checks. They "succeed" on a repository with nothing for
# them to look at, so their success alone does not mean the code was scanned.
BUILTIN_ANALYSERS = frozenset(
    {
        "agent_skill_scanner",
        "api_fuzzer",
        "auth_scanner",
        "business_logic",
        "ci_workflow_scanner",
        "dependency_confusion_scanner",
        "fortknoxx_dataflow",
        "llm_security",
    }
)


class InvalidScanTransition(ValueError):
    """Raised when code tries to move a scan along an edge the machine forbids."""


def normalize_status(value: str | None) -> ScanState:
    """Map any stored status string (current or legacy) to a ScanState."""
    raw = str(value or "").strip().lower()
    if raw in _LEGACY:
        return _LEGACY[raw]
    try:
        return ScanState(raw)
    except ValueError:
        return ScanState.QUEUED if not raw else ScanState.FAILED


def is_terminal(value: str | None) -> bool:
    return normalize_status(value) in TERMINAL_STATES


def assert_transition(current: str | None, target: ScanState) -> ScanState:
    """Validate ``current -> target``; returns ``target`` or raises."""
    src = normalize_status(current)
    if src == target:
        return target
    if src in TERMINAL_STATES or target not in _TRANSITIONS.get(src, frozenset()):
        raise InvalidScanTransition(f"Illegal scan transition {src.value} -> {target.value}")
    return target


def classify_outcome(detail: Mapping[str, Any]) -> str:
    """Return one of ``succeeded | failed | unavailable | skipped | not_run`` for a scanner."""
    status = str(detail.get("status", "")).lower()
    if status in {"success", "succeeded", "completed", "passed"}:
        return "succeeded"
    if status in {"skipped", "not_run"}:
        return status
    # Never guessed from a tool's own words: "404 Not Found" is a crash, not a missing tool.
    message = detail.get("error_message") or detail.get("error")
    if status == "unavailable" or detail.get("unavailable") or message == NOT_INSTALLED:
        return "unavailable"
    return "failed"


# A status reason that informs without making the scan incomplete.
REPOSITORY_IGNORE_FILE = "repository_ignore_file"


def coverage_gaps(scan: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The status reasons that name something which could not be checked."""
    # Not: a note about the checkout, a setting that was not used, or an ignore file in effect.
    return [r for r in failures(scan.get("status_reasons")) if r.get("reason") != REPOSITORY_IGNORE_FILE]


def ignore_file_notes(scan: Mapping[str, Any]) -> list[str]:
    """What a report must say about the repository narrowing its own scan."""
    reasons = scan.get("status_reasons") or []
    return [str(r.get("detail")) for r in reasons if r.get("reason") == REPOSITORY_IGNORE_FILE]


def _narrowed(scanner_details: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [
        {"scanner": name.lower(), "reason": REPOSITORY_IGNORE_FILE, "detail": sentence}
        for name, detail in sorted(scanner_details.items())
        for sentence in detail.get("repository_ignore_files") or []
    ]


def promised_scanners(required: Iterable[str], categories: Iterable[str], settings: Any) -> tuple[str, ...]:
    """Scanners without which this repository scan cannot claim to be complete.

    A category scan brings its own list. Otherwise the baseline counts, unless
    the user or the tier switched it off.
    """
    if tuple(categories):
        return tuple(required)
    baseline = [name for name in _BASELINE if getattr(settings, f"enable_{name}", False)]
    return tuple(sorted({*required, *baseline}))


def derive_terminal_status(
    scanner_details: Mapping[str, Mapping[str, Any]],
    *,
    required_scanners: Iterable[str] = (),
) -> tuple[ScanState, list[dict[str, Any]]]:
    """Turn per-scanner outcomes into a terminal state plus explicit reasons.

    ``required_scanners`` come from the scan profile: if one of them did not
    run (unavailable or failed), the scan cannot claim to be complete.
    """
    required = {s.lower() for s in required_scanners}
    outcomes = {name.lower(): classify_outcome(d) for name, d in scanner_details.items()}
    reasons: list[dict[str, Any]] = []

    for name, outcome in sorted(outcomes.items()):
        if outcome == "failed":
            reasons.append({"scanner": name, "reason": "failed"})
        elif outcome == "unavailable" and name in required:
            reasons.append({"scanner": name, "reason": "required_scanner_unavailable"})
        elif outcome == "not_run" and name in required:
            reasons.append({"scanner": name, "reason": "required_scanner_not_run"})
    for name in sorted(required):
        if outcomes.get(name, "skipped") == "skipped":
            why = next((d.get("skip_reason") for n, d in scanner_details.items() if n.lower() == name), None)
            detail = {"detail": why} if why else {}
            reasons.append({"scanner": name, "reason": "required_scanner_not_run", **detail})

    if not any(o == "succeeded" and name not in BUILTIN_ANALYSERS for name, o in outcomes.items()):
        listed = {reason["scanner"] for reason in reasons}
        reasons += [
            {"scanner": name, "reason": "unavailable"}
            for name, outcome in sorted(outcomes.items())
            if outcome == "unavailable" and name not in listed
        ]
        return ScanState.FAILED, reasons + _narrowed(scanner_details)
    state = ScanState.PARTIAL if reasons else ScanState.COMPLETED
    return state, reasons + _narrowed(scanner_details)


def scanner_runs_from_details(scanner_details: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Convert execution-report details into the coverage-ledger ``scanner_runs`` shape."""
    runs: list[dict[str, Any]] = []
    for name, detail in scanner_details.items():
        outcome = classify_outcome(detail)
        if outcome == "skipped":
            continue  # disabled by the user's settings: not a coverage gap
        run: dict[str, Any] = {
            "name": name,
            "status": "completed" if outcome == "succeeded" else outcome,
            "duration_ms": int(detail.get("duration_ms", 0) or 0),
            "findings_count": int(detail.get("findings_count", 0) or 0),
        }
        error = detail.get("error_message") or detail.get("skip_reason")
        if error:
            run["error"] = str(error)[:500]
        if detail.get("warnings"):
            run["warnings"] = list(detail["warnings"])
        if detail.get("isolation"):
            run["isolation"] = detail["isolation"]  # "sandbox" or "env_only"
        runs.append(run)
    return runs
