"""Tests for services.scan_pipeline: every scanner is tracked, outcomes drive the scan status."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from services.scan_pipeline import collect, repo_clone, runner
from services.scan_pipeline.spec import ScannerSpec
from services.scan_pipeline.tracking import ScanContext
from services.scan_state import ScanState, derive_terminal_status
from settings.models import ScannerSettings
from utils.scanner_health import ScanExecutionReport


class FakeCollection:
    def __init__(self) -> None:
        self.docs: list[dict] = []
        self.updates: list[tuple[dict, dict]] = []

    async def update_one(self, query: dict, update: dict, upsert: bool = False) -> None:
        self.updates.append((query, update))

    async def insert_many(self, docs: list[dict]) -> None:
        self.docs.extend(docs)

    async def delete_many(self, query: dict) -> None:
        self.docs.clear()


class FakeDB:
    def __init__(self) -> None:
        self.scans, self.repositories = FakeCollection(), FakeCollection()
        self.vulnerabilities, self.quality_issues, self.compliance_issues = (
            FakeCollection(),
            FakeCollection(),
            FakeCollection(),
        )
        self.sboms, self.hidden_findings = FakeCollection(), FakeCollection()

    def last_scan_set(self) -> dict:
        merged: dict = {}
        for _, update in self.scans.updates:
            merged.update(update.get("$set", {}))
        return merged


def _ctx(settings: Any = None, **kw: Any) -> ScanContext:
    return ScanContext(
        repo_id="r1",
        scan_id="s1",
        repo_path=kw.pop("repo_path", "/nonexistent"),
        settings=settings or ScannerSettings(),
        limits=SimpleNamespace(ai_scanner_timeout=5),
        repo_stats=SimpleNamespace(is_large_repo=False),
        report=ScanExecutionReport(scan_id="s1"),
        **kw,
    )


async def _found(ctx: ScanContext) -> list:
    return [{"title": "x"}]


async def _crash(ctx: ScanContext) -> list:
    raise RuntimeError("parser exploded")


def test_every_catalogue_scanner_is_aggregated_exactly_once():
    aggregated = [name for _, names in collect.AGGREGATION for name in names]
    catalogue = [spec.name for spec in collect.ALL_SCANNERS]
    assert len(aggregated) == len(set(aggregated))
    assert len(catalogue) == len(set(catalogue))
    assert set(aggregated) == set(catalogue) | {collect.DATAFLOW_DETECTOR}


def test_every_scanner_flag_is_a_real_setting():
    settings = ScannerSettings()
    missing = [s.flag for s in collect.ALL_SCANNERS if s.flag and not hasattr(settings, s.flag)]
    assert missing == []


@pytest.mark.parametrize(
    ("spec", "settings", "expected_status", "expected_outcome"),
    [
        (ScannerSpec("t", "enable_semgrep", _found), ScannerSettings(enable_semgrep=False), "skipped", None),
        (ScannerSpec("t", None, _found, precondition=lambda c: "no base_url"), None, "skipped", None),
        (ScannerSpec("t", None, _found, available=lambda: False), None, "failed", "unavailable"),
        (ScannerSpec("t", None, _crash), None, "failed", "failed"),
        (ScannerSpec("t", None, _found), None, "success", "succeeded"),
    ],
)
def test_run_spec_records_every_outcome(spec, settings, expected_status, expected_outcome):
    ctx = _ctx(settings)
    asyncio.run(collect.run_spec(spec, ctx))
    detail = ctx.report.scanner_details["t"]
    assert detail["status"] == expected_status
    if expected_outcome:
        from services.scan_state import classify_outcome

        assert classify_outcome(detail) == expected_outcome


def test_precondition_skip_keeps_the_reason():
    ctx = _ctx()
    asyncio.run(collect.run_spec(ScannerSpec("t", None, _found, precondition=lambda c: "no LLM key"), ctx))
    assert ctx.report.scanner_details["t"]["skip_reason"] == "no LLM key"


def test_scanner_timeout_is_recorded_as_failure():
    async def slow(ctx: ScanContext) -> list:
        await asyncio.sleep(5)
        return []

    ctx = _ctx()
    asyncio.run(collect.run_spec(ScannerSpec("t", None, slow, timeout=0), ctx))
    assert "Timed out" in ctx.report.scanner_details["t"]["error_message"]


def test_a_crashed_scanner_makes_the_scan_partial_not_clean():
    ctx = _ctx()
    asyncio.run(collect.run_spec(ScannerSpec("ok", None, _found), ctx))
    asyncio.run(collect.run_spec(ScannerSpec("broken", None, _crash), ctx))
    state, reasons = derive_terminal_status(ctx.report.scanner_details)
    assert state == ScanState.PARTIAL
    assert reasons == [{"scanner": "broken", "reason": "failed"}]


def test_aggregate_feeds_each_bucket_in_order():
    calls: list[tuple[str, list]] = []
    agg = SimpleNamespace(
        **{m: (lambda m: lambda f: calls.append((m, f)))(m) for m, _ in collect.AGGREGATION}
    )
    collect.aggregate(agg, {"pylint": [1], "flake8": [2], "semgrep": [3]})
    assert calls[0] == ("add_semgrep", [3])
    assert ("add_quality", [1, 2]) in calls


class _Settings:
    async def get_scanner_settings(self):
        return ScannerSettings()

    async def get_setting(self, category, key, default=None):
        return default

    async def get_api_keys(self):
        return {}


def test_process_scan_results_writes_partial_status_and_cleans_up(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('hi')\n")
    finding = {"title": "Hardcoded secret", "severity": "high", "file_path": "app.py", "line_start": 1}

    async def gosec(ctx: ScanContext) -> list:
        return [dict(finding)]

    monkeypatch.setattr(
        collect,
        "ALL_SCANNERS",
        (
            ScannerSpec("gosec", None, gosec),
            ScannerSpec("semgrep", None, _crash),
        ),
    )
    monkeypatch.setattr(collect, "refresh_route_inventory", lambda db, ctx: asyncio.sleep(0))
    monkeypatch.setattr(runner, "settings_manager", _Settings())
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY", "0")
    db = FakeDB()
    asyncio.run(runner.process_scan_results(db, "r1", "s1", str(repo)))

    final = db.last_scan_set()
    assert final["status"] == ScanState.PARTIAL.value
    assert final["scan_results"]["gosec"] == 1 and final["scan_results"]["semgrep"] == 0
    assert final["execution_report"]["scanner_details"]["semgrep"]["status"] == "failed"
    assert not repo.exists()


def test_process_scan_results_stores_what_it_left_out(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n")

    async def gosec(ctx: ScanContext) -> list:
        finding = {"title": "weak", "severity": "high", "file_path": "app.py", "line_start": 1}
        return [dict(finding), dict(finding)]

    monkeypatch.setattr(collect, "ALL_SCANNERS", (ScannerSpec("gosec", None, gosec),))
    monkeypatch.setattr(collect, "refresh_route_inventory", lambda db, ctx: asyncio.sleep(0))
    monkeypatch.setattr(runner, "settings_manager", _Settings())
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY", "0")
    db = FakeDB()
    asyncio.run(runner.process_scan_results(db, "r1", "s1", str(repo)))
    stored = [(d["scan_id"], d["stage"]) for d in db.hidden_findings.docs]
    assert stored == [("s1", "deduplication"), ("s1", "evidence_gate")]  # gosec is a lead to review
    assert db.last_scan_set()["hidden_total"] == 2


def test_process_scan_results_records_failure_and_still_cleans_up(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()

    async def boom(*args, **kwargs):
        raise RuntimeError("settings store down")

    monkeypatch.setattr(runner, "prepare", boom)
    db = FakeDB()
    asyncio.run(runner.process_scan_results(db, "r1", "s1", str(repo)))
    assert db.last_scan_set()["status"] == ScanState.FAILED.value
    assert not repo.exists()


@pytest.mark.parametrize("repo_id", ["", "../etc", "a/b", "a\\b", ".."])
def test_clone_dir_rejects_unsafe_ids(repo_id):
    assert repo_clone.get_secure_clone_dir(repo_id) is None
