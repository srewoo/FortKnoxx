"""How a stopped scan ends: cancelled or timed out, with what it found, and nothing frozen."""

from __future__ import annotations

import asyncio
import socket
import time

import httpx
import pytest

from api.routes import scans as scans_routes
from engines.api_testing.egress import EgressPolicy
from engines.api_testing.http import build_client
from services import dast_orchestrator, live_finish, scan_control, scan_jobs, scan_queue
from services.scan_pipeline import canary, collect, core_runners
from services.scan_pipeline.tracking import run_scanner_with_tracking
from tests.scanner_proc_helpers import STUBBORN, hanging_tool, started, survivors, watchdog  # noqa: F401
from tests.test_scan_control import _Db
from utils.scanner_health import ScanExecutionReport
from utils.scanner_lifecycle import ScanProcessesStopped, process_scope, stop_scan

pytestmark = pytest.mark.usefixtures("stand_in_tools")


@pytest.fixture(autouse=True)
def _private_dirs(monkeypatch, tmp_path):
    monkeypatch.setenv("FORTKNOXX_SCANNER_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    canary._cache.clear()
    yield
    canary._cache.clear()


def _live_scan(db):
    policy = EgressPolicy(scan_id="s1", allowed_hosts={"example.com"})
    handler = lambda request: httpx.Response(200, text="hello")  # noqa: E731
    return dast_orchestrator.run_dast_scan(
        db,
        scan_id="s1",
        repo_id="r1",
        target_url="https://example.com",
        scan_type="recon_nuclei",
        http_client=build_client(policy, inner=httpx.MockTransport(handler)),
    )


def _queued_scan():
    return _Db({"id": "s1", "repo_id": "r1", "status": "queued"})


def _assert_stopped_with_findings(db, result, state):
    scan = db.scans.docs[0]
    assert (result["status"], scan["status"]) == (state, state), (result, scan)
    assert scan["scan_completeness"] == "PARTIAL" and "internal error" not in scan["error_message"]
    assert db.vulnerabilities.docs, "what was found before the stop is kept"
    assert scan["vulnerabilities_count"] + scan["review_count"] == len(db.vulnerabilities.docs)


@pytest.mark.live_target  # "nuclei" here is a stand-in script that only sleeps
def test_cancel_during_nuclei_ends_cancelled_and_keeps_findings(monkeypatch, tmp_path):
    pids = hanging_tool(monkeypatch, tmp_path, "nuclei")
    db = _queued_scan()

    async def scenario():
        job = asyncio.create_task(_live_scan(db))
        running = await asyncio.to_thread(started, pids)
        db.scans.docs[0]["status"] = "cancelled"  # what the cancel route writes
        assert scan_control.request_cancel("s1")
        return await asyncio.wait_for(job, 20), survivors(running)

    result, left = asyncio.run(scenario())
    assert left == []
    _assert_stopped_with_findings(db, result, "cancelled")


@pytest.mark.live_target  # "nuclei" here is a stand-in script that only sleeps
def test_deadline_during_nuclei_ends_timed_out_and_keeps_findings(monkeypatch, tmp_path):
    pids = hanging_tool(monkeypatch, tmp_path, "nuclei")
    monkeypatch.setenv("FORTKNOXX_LIVE_SCAN_TIMEOUT_S", "4")
    db = _queued_scan()

    async def scenario():
        result = await asyncio.wait_for(_live_scan(db), 20)
        return result, survivors(started(pids))

    result, left = asyncio.run(scenario())
    assert left == []
    _assert_stopped_with_findings(db, result, "timed_out")


def test_an_internal_error_never_overwrites_a_cancelled_verdict(monkeypatch):
    db = _queued_scan()

    async def breaks(*args, **kwargs):
        db.scans.docs[0]["status"] = "cancelled"  # cancelled by another worker process
        raise RuntimeError("boom")

    monkeypatch.setattr(dast_orchestrator, "_check_cors_reflection", breaks)
    result = asyncio.run(_live_scan(db))
    assert db.scans.docs[0]["status"] == result["status"] == "cancelled"


def _cancel_then_break(monkeypatch, name, module=dast_orchestrator):
    """A real bug that coincides with a cancel."""

    async def breaks(*args, **kwargs):
        assert scan_control.request_cancel("s1")
        raise KeyError("real-bug-marker")

    monkeypatch.setattr(module, name, breaks)


def test_a_bug_that_coincides_with_a_cancel_is_logged(monkeypatch, caplog):
    _cancel_then_break(monkeypatch, "_check_cors_reflection")
    result = asyncio.run(_live_scan(_queued_scan()))
    assert result["status"] == "cancelled"
    logged = [r for r in caplog.records if r.exc_info and r.exc_info[0] is KeyError]
    assert [r.levelname for r in logged] == ["WARNING"] and "real-bug-marker" in caplog.text


def test_an_error_after_the_findings_were_saved_does_not_save_them_twice(monkeypatch):
    from scanners import nuclei_scanner

    async def nothing(*args, **kwargs):
        return []

    monkeypatch.setattr(nuclei_scanner, "scan_url", nothing)
    _cancel_then_break(monkeypatch, "record_route_coverage", live_finish)  # where the ending is written
    db = _queued_scan()
    result = asyncio.run(_live_scan(db))
    _assert_stopped_with_findings(db, result, "cancelled")
    titles = [f["title"] for f in db.vulnerabilities.docs]
    assert sorted(titles) == sorted(set(titles))


def test_schemathesis_keeps_the_identities_that_finished(monkeypatch):
    from scanners.schemathesis_scanner import SchemathesisScanner

    async def run(self, repo_path, base_url, spec_path, headers, max_examples, timeout_s):
        if headers:
            raise ScanProcessesStopped("stopped")
        return [{"title": "found"}], {"operations": 1}

    monkeypatch.setattr(SchemathesisScanner, "_run", run)
    identities = [{"name": "anonymous"}, {"name": "a", "headers": {"x": "y"}}, {"name": "b"}]
    out = asyncio.run(SchemathesisScanner().scan_identities(".", identities))
    assert [f["title"] for f in out["findings"]] == ["found (as anonymous)"]
    assert out["executability"]["a"]["status"] == "error" and "b" not in out["executability"]


def _success(name):
    report = ScanExecutionReport(scan_id="s")
    report.record_scanner_result(name, success=True)
    return report


def test_a_cancelled_scan_does_not_poison_the_canary_cache():
    report = _success("bandit")

    async def scenario():
        with process_scope("scan-A"):
            stop_scan("scan-A")
            return await canary.apply(report, collect.ALL_SCANNERS, {})

    assert asyncio.run(scenario()) == {}
    assert canary._cache == {} and report.scanner_details["bandit"]["status"] == "success"


def test_a_probe_stopped_midway_is_not_cached(monkeypatch):
    async def interrupted(spec, api_keys):
        stop_scan("scan-A")
        return "did not run cleanly"

    monkeypatch.setattr(canary, "_probe", interrupted)

    async def scenario():
        with process_scope("scan-A"):
            return await canary.apply(_success("bandit"), collect.ALL_SCANNERS, {})

    assert asyncio.run(scenario()) == {} and canary._cache == {}


def test_the_cancel_route_stops_a_running_repository_scan(monkeypatch, tmp_path):
    pids = hanging_tool(monkeypatch, tmp_path, "gitleaks")
    db = _Db({"id": "s1", "repo_id": "r1", "status": "running"})

    async def ignore(*args, **kwargs):
        return None

    db.scan_jobs = type("Jobs", (), {"update_many": staticmethod(ignore)})()

    async def scenario():
        with process_scope("s1"):  # what the pipeline opens around a repository scan
            job = asyncio.create_task(core_runners.run_gitleaks_scan(str(tmp_path)))
            running = await asyncio.to_thread(started, pids)
            await scans_routes.cancel_scan("s1", None, db=db, git=None)
            left = await asyncio.to_thread(survivors, running)
            await asyncio.gather(job, return_exceptions=True)
            return left

    assert asyncio.run(scenario()) == []


def test_a_workers_job_can_be_stopped_by_its_scan_id(monkeypatch, tmp_path):
    """Pull request scans have no scope of their own: the job's scope is what a cancel finds."""
    pids = hanging_tool(monkeypatch, tmp_path, "gitleaks")

    async def only_a_tool(db, scan, kind):
        await asyncio.gather(core_runners.run_gitleaks_scan(str(tmp_path)), return_exceptions=True)

    async def ignore(*args, **kwargs):
        return None

    monkeypatch.setattr(scan_jobs, "_run", only_a_tool)
    monkeypatch.setattr(scan_jobs, "announce", ignore)
    monkeypatch.setattr(scan_queue, "hold", lambda scan: None)

    async def scenario():
        job = asyncio.create_task(scan_jobs.run_job(object(), {"id": "j1", "job": {"kind": "pull_request"}}))
        running = await asyncio.to_thread(started, pids)
        scan_control.request_cancel("j1")
        left = await asyncio.to_thread(survivors, running)
        await asyncio.wait_for(job, 10)
        return left

    assert asyncio.run(scenario()) == []


async def _longest_gap(until) -> float:
    worst, last = 0.0, time.monotonic()
    while not until():
        await asyncio.sleep(0.02)
        now = time.monotonic()
        worst, last = max(worst, now - last), now
    return worst


def test_cancel_does_not_freeze_the_loop_on_a_tool_that_ignores_term(monkeypatch, tmp_path):
    pids = hanging_tool(monkeypatch, tmp_path, "gitleaks", STUBBORN)

    async def scenario():
        with process_scope("s1"):
            job = asyncio.create_task(core_runners.run_gitleaks_scan(str(tmp_path)))
            running = await asyncio.to_thread(started, pids)
            ticks = asyncio.create_task(_longest_gap(job.done))
            await asyncio.sleep(0.05)
            scan_control.request_cancel("s1")
            gap = await ticks
            await asyncio.gather(job, return_exceptions=True)
            return gap, survivors(running)

    gap, left = asyncio.run(scenario())
    assert left == [] and gap < 0.5, gap


@pytest.mark.parametrize("entry", ["thread", "asyncio"])
def test_a_timeout_waits_for_the_kill_without_freezing_the_loop(monkeypatch, tmp_path, entry):
    from utils import scanner_proc

    pids = hanging_tool(monkeypatch, tmp_path, "gitleaks", STUBBORN)

    async def asyncio_tool():
        process = await scanner_proc.create_subprocess_exec("gitleaks", needs_network=False)
        await process.communicate()

    scanner = (lambda: core_runners.run_gitleaks_scan(str(tmp_path))) if entry == "thread" else asyncio_tool

    async def scenario():
        job = asyncio.create_task(
            run_scanner_with_tracking(
                "gitleaks", scanner, ScanExecutionReport(scan_id="s"), timeout_seconds=1
            )
        )
        gap = await _longest_gap(job.done)
        # Gone when the step returns: the checkout is removed next.
        return gap, survivors(started(pids), wait_s=0.2)

    gap, left = asyncio.run(scenario())
    assert left == [] and gap < 0.5, gap
