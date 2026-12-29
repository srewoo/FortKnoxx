"""A scan never reads as complete when a scanner it depends on did not run.

sast-wrappers/V1 and N3.
"""

from __future__ import annotations

import asyncio
import dataclasses

import pytest

from services.release_gate import evaluate_gate
from services.scan_pipeline import collect, runner
from services.scan_pipeline.spec import ScannerSpec
from services.scan_state import BUILTIN_ANALYSERS, ScanState, classify_outcome, derive_terminal_status
from settings.models import ScannerSettings
from tests.api.memdb import MemDB
from tests.test_scan_pipeline import _ctx, _found, _Settings

OK = {"status": "success"}


@pytest.mark.parametrize(
    "message",
    [
        "Gitleaks exited 2 without a report: config file not found",
        "HTTP 404 Not Found while downloading the database",
        "package x is not installed in the scanned project",
        "rule pack not available",
    ],
)
def test_a_failure_that_mentions_something_missing_is_still_a_failure(message):
    detail = {"status": "failed", "error_message": message}
    assert classify_outcome(detail) == "failed"
    state, _ = derive_terminal_status({"semgrep": OK, "trivy": detail})
    assert state == ScanState.PARTIAL


def test_nothing_ran_is_failed_and_names_the_scanners():
    missing = {"status": "failed", "error_message": "x", "unavailable": True}
    state, reasons = derive_terminal_status({"semgrep": missing, "trivy": missing})
    assert state == ScanState.FAILED
    assert {r["scanner"] for r in reasons} == {"semgrep", "trivy"}


def test_every_scanner_switched_off_is_not_a_completed_scan():
    state, _ = derive_terminal_status({"semgrep": {"status": "skipped"}})
    assert state == ScanState.FAILED


def test_a_required_scanner_switched_off_is_a_gap():
    state, reasons = derive_terminal_status(
        {"semgrep": OK, "trivy": {"status": "skipped"}}, required_scanners=["trivy"]
    )
    assert state == ScanState.PARTIAL
    assert reasons == [{"scanner": "trivy", "reason": "required_scanner_not_run"}]


async def _no_kev_feed(*_args, **_kwargs) -> frozenset[str]:
    """The known-exploited list is fetched from the internet; tests stay local."""
    return frozenset()


def _scan(tmp_path, monkeypatch, *specs, **kwargs) -> dict:
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(collect, "ALL_SCANNERS", specs)
    monkeypatch.setattr(runner, "settings_manager", _Settings())
    monkeypatch.setattr("services.contextual_risk.load_kev_catalog", _no_kev_feed)
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY", "0")
    monkeypatch.setenv("FORTKNOXX_SCANNER_CANARY", "0")

    async def scenario():
        db = MemDB()
        await db.scans.insert_one({"id": "s", "repo_id": "r", "status": "queued"})
        await db.repositories.insert_one({"id": "r"})
        await runner.process_scan_results(db, "r", "s", str(repo), **kwargs)
        return await db.scans.find_one({"id": "s"})

    return asyncio.run(scenario())


@pytest.mark.parametrize("engine", ["semgrep", "gitleaks"])
def test_a_default_scan_without_a_core_engine_is_partial(tmp_path, monkeypatch, engine):
    other = "gitleaks" if engine == "semgrep" else "semgrep"
    scan = _scan(
        tmp_path,
        monkeypatch,
        ScannerSpec(engine, None, _found, available=lambda: False, installed=lambda: False),
        ScannerSpec(other, None, _found),
    )
    assert scan["status"] == "partial"
    assert {"scanner": engine, "reason": "required_scanner_unavailable"} in scan["status_reasons"]
    runs = {run["name"]: run["status"] for run in scan["scanner_runs"]}
    assert runs[engine] == "unavailable"


def test_a_scan_where_nothing_is_installed_is_failed_with_a_reason(tmp_path, monkeypatch):
    absent = {"available": lambda: False, "installed": lambda: False}
    scan = _scan(
        tmp_path,
        monkeypatch,
        ScannerSpec("semgrep", None, _found, **absent),
        ScannerSpec("gitleaks", None, _found, **absent),
    )
    assert scan["status"] == "failed"
    assert "Nothing was checked" in scan["error_message"]
    assert scan["security_score"] is None and scan["quality_score"] is None


@pytest.mark.parametrize(
    ("available", "installed", "outcome", "words"),
    [
        (lambda: False, lambda: True, "failed", "installed but does not run"),
        (lambda: 1 / 0, lambda: True, "failed", "Could not check"),
        (lambda: False, lambda: False, "unavailable", "not available"),
    ],
)
def test_broken_is_not_the_same_as_absent(available, installed, outcome, words):
    ctx = _ctx()
    spec = ScannerSpec("t", None, _found, available=available, installed=installed)
    asyncio.run(collect.run_spec(spec, ctx))
    detail = ctx.report.scanner_details["t"]
    assert classify_outcome(detail) == outcome
    assert words in detail["error_message"]


@pytest.mark.parametrize("name", ["nuclei", "sqlfluff", "pydeps"])
def test_every_external_tool_has_an_install_check(name):
    spec = next(s for s in collect.ALL_SCANNERS if s.name == name)
    assert spec.available is not None


def test_a_failed_semgrep_lookup_is_not_remembered(monkeypatch):
    from services.scan_pipeline import core_runners

    core_runners.resolve_semgrep.cache_clear()
    with monkeypatch.context() as patch:
        patch.setattr(core_runners, "semgrep_candidates", list)
        assert core_runners.resolve_semgrep() is None
    patch_target = "/bin/sh"
    monkeypatch.setattr(core_runners, "semgrep_candidates", lambda: [patch_target])
    monkeypatch.setattr(core_runners, "_runs", lambda path: True)
    assert core_runners.resolve_semgrep() == patch_target
    core_runners.resolve_semgrep.cache_clear()


def _without_external_tools() -> tuple[ScannerSpec, ...]:
    """The real catalogue on a machine with no scanning engine installed."""
    absent = {"available": lambda: False, "installed": lambda: False}
    return tuple(
        spec if spec.name in BUILTIN_ANALYSERS else dataclasses.replace(spec, **absent)
        for spec in collect.ALL_SCANNERS
    )


class _EnginesOff(_Settings):
    async def get_scanner_settings(self):
        return ScannerSettings(enable_semgrep=False, enable_gitleaks=False)


@pytest.mark.parametrize("settings", [_Settings, _EnginesOff])
def test_only_built_in_analysers_running_is_not_a_scan(tmp_path, monkeypatch, settings):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(collect, "ALL_SCANNERS", _without_external_tools())
    monkeypatch.setattr(runner, "settings_manager", settings())
    monkeypatch.setattr("services.contextual_risk.load_kev_catalog", _no_kev_feed)
    monkeypatch.setenv("FORTKNOXX_SCANNER_CANARY", "0")

    async def scenario():
        db = MemDB()
        await db.scans.insert_one({"id": "s", "repo_id": "r", "status": "queued"})
        await db.repositories.insert_one({"id": "r"})
        await runner.process_scan_results(db, "r", "s", str(repo))
        return await db.scans.find_one({"id": "s"})

    scan = asyncio.run(scenario())
    assert any(run["status"] == "completed" for run in scan["scanner_runs"])
    assert scan["status"] == "failed", scan["status_reasons"]
    assert "Nothing was checked" in scan["error_message"]
    assert scan["security_score"] is None


def test_every_scanner_without_an_install_check_counts_as_built_in():
    unchecked = {spec.name for spec in collect.ALL_SCANNERS if spec.available is None}
    # cross_file needs Opengrep and has no probe on purpose: a missing engine is a failure
    # (tests/cross_file/test_scan.py). It is not built in, so its success counts as a scan.
    assert unchecked - BUILTIN_ANALYSERS == {"cross_file"}
    assert {s.name for s in collect.ALL_SCANNERS} | {collect.DATAFLOW_DETECTOR} >= BUILTIN_ANALYSERS


def test_a_scan_missing_a_core_engine_has_no_security_score(tmp_path, monkeypatch):
    scan = _scan(
        tmp_path,
        monkeypatch,
        ScannerSpec("semgrep", None, _found, available=lambda: False, installed=lambda: False),
        ScannerSpec("gitleaks", None, _found),
    )
    assert scan["status"] == "partial" and scan["security_score"] is None


def test_the_gate_says_that_a_required_scanner_was_switched_off():
    state, reasons = derive_terminal_status(
        {"semgrep": OK, "trivy": {"status": "skipped", "skip_reason": "Disabled in settings"}},
        required_scanners=["trivy"],
    )
    gate = evaluate_gate({"id": "s", "status": state.value, "status_reasons": reasons}, [])
    assert "trivy did not run: disabled in settings" in gate["reasons"][0].lower()


async def _crashes(_ctx) -> list:
    raise RuntimeError("tool crashed")


@pytest.mark.parametrize(("second", "expected"), [(_crashes, None), (_found, 100)])
def test_with_both_core_engines_off_a_failed_tool_leaves_no_security_score(
    tmp_path, monkeypatch, second, expected
):
    async def nothing_to_check(_ctx) -> list:
        return []  # what a wrapper does on a repository with none of its files

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n")
    specs = (
        ScannerSpec("semgrep", "enable_semgrep", _found),
        ScannerSpec("gitleaks", "enable_gitleaks", _found),
        ScannerSpec("gosec", None, nothing_to_check),
        ScannerSpec("bandit", None, second),
    )
    monkeypatch.setattr(collect, "ALL_SCANNERS", specs)
    monkeypatch.setattr(runner, "settings_manager", _EnginesOff())
    monkeypatch.setattr("services.contextual_risk.load_kev_catalog", _no_kev_feed)
    monkeypatch.setenv("FORTKNOXX_DATAFLOW_VERIFY", "0")
    monkeypatch.setenv("FORTKNOXX_SCANNER_CANARY", "0")

    async def scenario():
        db = MemDB()
        await db.scans.insert_one({"id": "s", "repo_id": "r", "status": "queued"})
        await db.repositories.insert_one({"id": "r"})
        await runner.process_scan_results(db, "r", "s", str(repo))
        return await db.scans.find_one({"id": "s"})

    scan = asyncio.run(scenario())
    assert scan["status"] == ("partial" if expected is None else "completed"), scan["status_reasons"]
    if expected is None:
        assert scan["security_score"] is None
    else:
        assert scan["security_score"] is not None
