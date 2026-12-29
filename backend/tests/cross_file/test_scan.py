"""The scanner inside the pipeline: what counts as run, partial, failed or skipped."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanners import cross_file
from services.scan_pipeline.collect import ALL_SCANNERS, aggregate, run_spec
from services.scan_pipeline.tracking import ScanContext
from services.scan_state import classify_outcome
from settings.models import ScannerSettings
from utils.scanner_health import ScanExecutionReport

from .support import APPS, HERE, NO_ENGINE, engine

SPEC = next(spec for spec in ALL_SCANNERS if spec.name == "cross_file")


def _context(repo: Path, **settings) -> ScanContext:
    return ScanContext(
        repo_id="r",
        scan_id="s",
        repo_path=str(repo),
        settings=ScannerSettings().model_copy(update={"enable_cross_file": True, **settings}),
        limits=SimpleNamespace(ai_scanner_timeout=600),
        repo_stats=None,
        report=ScanExecutionReport(scan_id="s"),
    )


def _scan(ctx: ScanContext) -> list:
    return asyncio.run(run_spec(SPEC, ctx))


def _spring(tmp_path: Path) -> Path:
    return Path(shutil.copytree(APPS / "spring", tmp_path / "repo"))


@pytest.fixture
def stand_in(tmp_path, monkeypatch, stand_in_tools):
    """A program in the engine's place that prints a recorded report, or does what a test says."""

    def make(body: str) -> None:
        script = tmp_path / "opengrep"
        script.write_text(f"#!/bin/sh\n{body}\n")
        script.chmod(0o755)
        monkeypatch.setenv("FORTKNOXX_OPENGREP_BIN", str(script))

    return make


def _replay(name: str) -> str:
    return f'cat "{HERE / "recorded" / name}.json"'


def _detail(ctx: ScanContext) -> dict:
    return ctx.report.scanner_details["cross_file"]


def test_off_unless_switched_on(tmp_path):
    ctx = _context(_spring(tmp_path), enable_cross_file=False)
    assert ScannerSettings().enable_cross_file is False
    assert _scan(ctx) == []
    assert _detail(ctx)["status"] == "skipped"


def test_a_repository_without_a_supported_language_is_skipped_with_the_reason(tmp_path):
    (tmp_path / "main.go").write_text("package main")
    ctx = _context(tmp_path)
    assert _scan(ctx) == []
    assert _detail(ctx)["status"] == "skipped"
    assert "Java, Python or JavaScript" in _detail(ctx)["skip_reason"]
    assert ctx.cross_file is None


def test_a_missing_engine_is_a_failure_not_an_absence(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_OPENGREP_BIN", str(tmp_path / "no-such-engine"))
    ctx = _context(_spring(tmp_path))
    assert _scan(ctx) == []
    assert classify_outcome(_detail(ctx)) == "failed"  # "unavailable" would leave the scan completed
    assert "Opengrep" in _detail(ctx)["error_message"]


def test_findings_and_a_summary(tmp_path, stand_in):
    stand_in(_replay("spring_flow"))
    ctx = _context(_spring(tmp_path))
    (finding,) = _scan(ctx)
    assert finding["detected_by"] == "Opengrep cross-file"
    assert classify_outcome(_detail(ctx)) == "succeeded"
    summary = ctx.cross_file
    assert (summary["engine"], summary["languages"]) == ("opengrep 2.2.0", ["Java"])
    assert (summary["findings"], summary["cross_file_findings"], summary["gaps"]) == (1, 1, [])
    assert len(summary["ruleset"]) == 64 and summary["depth"] == 5
    assert summary["limits"]


def test_a_gap_makes_the_scanner_failed_and_keeps_what_was_found(tmp_path, stand_in):
    stand_in(_replay("uncovered"))
    (tmp_path / "a.ts").write_text("x")
    ctx = _context(tmp_path)
    _scan(ctx)
    assert classify_outcome(_detail(ctx)) == "failed"
    assert "left out of the cross-file graph" in _detail(ctx)["error_message"]
    assert ctx.cross_file["gaps"]


def test_an_engine_that_ends_badly_is_not_a_clean_run(tmp_path, stand_in):
    stand_in("echo crash >&2; exit 2")
    ctx = _context(_spring(tmp_path))
    assert _scan(ctx) == []
    assert classify_outcome(_detail(ctx)) == "failed"
    assert ctx.cross_file["languages"] == []


def test_one_language_running_out_of_time_does_not_lose_the_other(tmp_path, stand_in, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_CROSSFILE_TIMEOUT", "3")
    stand_in(f'case "$*" in *java.yaml*) {_replay("spring_flow")};; *) sleep 30;; esac')
    repo = _spring(tmp_path)
    (repo / "a.py").write_text("x = 1")
    ctx = _context(repo)
    assert len(_scan(ctx)) == 1
    assert "Python" in _detail(ctx)["error_message"]
    assert "time budget" in _detail(ctx)["error_message"]
    assert ctx.cross_file["languages"] == ["Java"]


def test_javascript_beside_typescript_is_said_to_be_a_limit(tmp_path, stand_in):
    stand_in("exit 2")
    (tmp_path / "a.js").write_text("x")
    (tmp_path / "b.ts").write_text("x")
    ctx = _context(tmp_path)
    _scan(ctx)
    assert any("between JavaScript and TypeScript" in limit for limit in ctx.cross_file["limits"])


def test_the_timeout_leaves_the_scanner_time_to_report():
    assert SPEC.timeout > cross_file.DEFAULT_BUDGET_S


@pytest.mark.skipif(engine() is None, reason=NO_ENGINE)
def test_a_two_file_flow_through_the_production_path_with_the_real_engine(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_OPENGREP_BIN", engine())
    ctx = _context(Path(shutil.copytree(APPS / "flask", tmp_path / "repo")))
    findings = _scan(ctx)
    assert classify_outcome(_detail(ctx)) == "succeeded", _detail(ctx)

    from services.scan_aggregator import ScanAggregator

    aggregator = ScanAggregator(repo_id="r", scan_id="s")
    aggregate(aggregator, {"cross_file": findings})
    stored = aggregator.vulnerabilities
    assert len(stored) == 5
    assert {f["evidence_level"] for f in stored} == {"traced"}
    assert all(f["cross_file"] and f["taint_trace"] for f in stored)
