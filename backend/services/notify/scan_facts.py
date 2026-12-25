"""What a stored scan is, read the same way by everything that reports on scans."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from services.notify.models import ScanKind
from services.scan_state import ScanState, normalize_status

_LIVE_TYPES = frozenset({"dast", "api_schemathesis", "recon_nuclei"})


def kind_of(scan: Mapping[str, Any]) -> ScanKind:
    """repository, pull_request, runner, agent or live. A type nobody knows counts as
    live: no descriptions are sent for it, and its silence proves nothing."""
    scan_type = scan.get("scan_type")
    if scan_type == "pull_request":
        return "pull_request"
    if scan.get("execution") == "runner":
        return "runner"
    if scan_type == "pentest":
        return "agent"
    if scan_type:
        return "live"
    return "repository"


def on_default_branch(scan: Mapping[str, Any], repo: Mapping[str, Any], branch: str | None = None) -> bool:
    """``branch``: the one a runner was given, which the scan itself doesn't record."""
    if kind_of(scan) == "pull_request":
        return False
    wanted = branch or (scan.get("job") or {}).get("branch")
    return not wanted or wanted == repo.get("branch")


def not_run(scan: Mapping[str, Any]) -> list[str]:
    """Scanners and checks that were meant to run and did not finish."""
    ledger = scan.get("coverage_ledger") or {}
    runs = scan.get("scanner_runs") or ledger.get("scanners_failed_or_skipped") or []
    names = [run.get("name") for run in runs if str(run.get("status")) != "completed"]
    names += [reason.get("scanner") for reason in scan.get("status_reasons") or []]
    return list(dict.fromkeys(str(name) for name in names if name))


def is_incomplete(scan: Mapping[str, Any]) -> bool:
    state = normalize_status(scan.get("status"))
    failed = state in (ScanState.FAILED, ScanState.PARTIAL, ScanState.TIMED_OUT)
    return failed or scan.get("scan_completeness") == "PARTIAL"
