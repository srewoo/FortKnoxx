"""Ledger entries for the access stages: what they did not do and what they left on the target."""

from __future__ import annotations

from typing import Any

import httpx

from engines.api_testing.created import created_by

COVERAGE = ("inconclusive", "not_run", "tests_errored", "left_out", "test_data_left_at")


def _entry(name: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {"name": name, "status": "completed", "duration_ms": 0, "findings_count": len(findings)}


def _ended(entry: dict[str, Any], outcome: dict[str, Any]) -> dict[str, Any]:
    entry["status"] = outcome.get("status", entry["status"])
    if outcome.get("reason"):
        entry["error"] = outcome["reason"]
    if outcome.get("warnings"):
        entry["warnings"] = list(outcome["warnings"])
    return entry


def access_suite_run(access: dict[str, Any]) -> dict[str, Any]:
    entry = _ended(_entry("AccessSuite", access["findings"]), access)
    summary = access.get("summary") or {}
    return {**entry, **{k: summary[k] for k in COVERAGE if summary.get(k)}}


def write_probe_run(probe: Any, findings: list[dict[str, Any]], client: httpx.AsyncClient) -> dict[str, Any]:
    """Read after the findings were re-confirmed: those proofs create objects too."""
    report: dict[str, Any] = getattr(probe, "report", dict)()
    left = list(report.get("test_data_left_at") or [])
    left += [e for e in created_by(client).left() if e not in left]
    entry = _ended(_entry("WriteAccessProbe", findings), report)
    if not left:
        return entry
    if entry["status"] == "completed":
        why = f"{len(left)} test items may still be on the target."
        entry = _ended(entry, {"status": "partial", "reason": why, "warnings": [why]})
    return {**entry, "test_data_left_at": left}
