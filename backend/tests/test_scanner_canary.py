"""Tests for the core-scanner canary and the contract case registry."""

from __future__ import annotations

import asyncio

import pytest

from engines.feature_tiers import FEATURES, PENDING_CONTRACT, Tier
from scanner_contracts.cases import CASES, NO_CONTRACT_YET, by_scanner
from scanner_contracts.check import Verdict, matches
from services.scan_pipeline import canary, collect
from services.scan_state import ScanState, derive_terminal_status
from utils.scanner_health import ScanExecutionReport

SPECS = {s.name: s for s in collect.ALL_SCANNERS}


@pytest.fixture(autouse=True)
def _fresh_cache():
    canary._cache.clear()
    yield
    canary._cache.clear()


def _report_with_success(name: str, count: int = 0) -> ScanExecutionReport:
    report = ScanExecutionReport(scan_id="s")
    report.record_scanner_result(name, success=True, findings_count=count)
    return report


def test_every_contract_case_names_a_catalogue_scanner():
    assert {c.scanner for c in CASES} <= SPECS.keys()
    assert set(NO_CONTRACT_YET) <= SPECS.keys()
    assert not {c.scanner for c in CASES} & set(NO_CONTRACT_YET)


def test_every_default_on_scanner_has_a_contract_or_a_stated_reason():
    from settings.models import ScannerSettings

    defaults = ScannerSettings()
    on = {s.name for s in collect.ALL_SCANNERS if s.flag and getattr(defaults, s.flag, False)}
    covered = set(by_scanner()) | set(NO_CONTRACT_YET)
    assert on - covered == set()


def test_pending_contract_lists_exactly_the_scanners_without_a_case():
    flag_of = {s.name: s.flag for s in collect.ALL_SCANNERS}
    without_case = {flag_of[n] for n in NO_CONTRACT_YET}
    pending_in_catalogue = {f for f in PENDING_CONTRACT if f in flag_of.values()}
    assert pending_in_catalogue == without_case


def test_core_scanners_all_have_canaries():
    core_flags = {k for k, f in FEATURES.items() if f.tier is Tier.CORE and k.startswith("enable_")}
    canaried = {s.flag for s in canary.core_specs(collect.ALL_SCANNERS)}
    assert canaried == core_flags


def test_canary_failure_turns_a_clean_core_run_into_partial(monkeypatch):
    async def broken(spec, api_keys):
        return "returned no findings on its known-vulnerable fixture"

    monkeypatch.setattr(canary, "_probe", broken)
    report = _report_with_success("bandit")
    failures = asyncio.run(canary.apply(report, collect.ALL_SCANNERS, {}))
    assert "bandit" in failures
    assert report.scanner_details["bandit"]["status"] == "failed"
    assert report.scanners_failed == 1 and report.scanners_succeeded == 0
    state, _ = derive_terminal_status(report.scanner_details)
    assert state == ScanState.FAILED  # bandit was the only scanner in this report


def test_canary_results_are_cached(monkeypatch):
    calls = []

    async def probe(spec, api_keys):
        calls.append(spec.name)
        return None

    monkeypatch.setattr(canary, "_probe", probe)
    specs = [SPECS["bandit"]]
    asyncio.run(canary.canary_failures(specs, {}, now=100.0))
    asyncio.run(canary.canary_failures(specs, {}, now=200.0))
    asyncio.run(canary.canary_failures(specs, {}, now=100.0 + canary._TTL_S + 1))
    assert calls == ["bandit", "bandit"]


def test_kill_switch_disables_the_canary(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_SCANNER_CANARY", "0")
    report = _report_with_success("bandit")
    assert asyncio.run(canary.apply(report, collect.ALL_SCANNERS, {})) == {}
    assert report.scanner_details["bandit"]["status"] == "success"


def test_failed_or_skipped_scanners_are_not_canaried(monkeypatch):
    async def must_not_run(spec, api_keys):
        raise AssertionError("probe ran")

    monkeypatch.setattr(canary, "_probe", must_not_run)
    report = ScanExecutionReport(scan_id="s")
    report.record_scanner_result("bandit", success=False, error_message="boom")
    report.record_scanner_result("semgrep", success=True, skipped=True, skip_reason="Disabled in settings")
    assert asyncio.run(canary.apply(report, collect.ALL_SCANNERS, {})) == {}


def test_matches_requires_file_and_keyword():
    case = by_scanner()["bandit"]
    assert matches({"file_path": "/x/util.py", "title": "subprocess call with shell=True"}, case)
    assert not matches({"file_path": "/x/other.py", "title": "shell=True"}, case)
    assert not matches({"file_path": "/x/util.py", "title": "unrelated"}, case)


def test_verdict_is_a_plain_record():
    v = Verdict(ok=False, reason="r", raw=[], findings=[], detail={})
    assert not v.ok and v.reason == "r"
