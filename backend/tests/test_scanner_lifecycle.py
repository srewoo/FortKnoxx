"""Nothing a scanner started survives its timeout or the scan's cancellation.

platform/V8 and sast-wrappers/V7: a timeout used to leave the thread and the
child running on a deleted checkout, and a cancel killed nothing.
"""

from __future__ import annotations

import asyncio

import pytest

from services import scan_control
from services.scan_pipeline import collect, core_runners, runner
from services.scan_pipeline.spec import ScannerSpec
from services.scan_pipeline.tracking import run_scanner_with_tracking
from tests.scanner_proc_helpers import hanging_tool, started, survivors, watchdog  # noqa: F401
from tests.test_scan_pipeline import FakeDB, _Settings
from utils.scan_limits import run_with_timeout
from utils.scanner_health import ScanExecutionReport

pytestmark = pytest.mark.usefixtures("stand_in_tools")


def _gitleaks(tmp_path):
    return lambda: core_runners.run_gitleaks_scan(str(tmp_path))


def test_scanner_timeout_kills_the_whole_group(monkeypatch, tmp_path):
    pids = hanging_tool(monkeypatch, tmp_path, "gitleaks")
    report = ScanExecutionReport(scan_id="s")

    async def scenario():
        # 5 s, not 2: on a busy machine a freshly written script can take seconds to start.
        await run_scanner_with_tracking("gitleaks", _gitleaks(tmp_path), report, timeout_seconds=5)
        # Still inside the event loop: the kill must not depend on shutting it down.
        return survivors(started(pids))

    assert asyncio.run(scenario()) == []
    assert report.scanner_details["gitleaks"]["status"] == "failed"


def test_run_with_timeout_kills_the_whole_group(monkeypatch, tmp_path):
    pids = hanging_tool(monkeypatch, tmp_path, "gitleaks")

    async def scenario():
        assert await run_with_timeout(_gitleaks(tmp_path)(), 5, default_return="gone") == "gone"
        return survivors(started(pids))

    assert asyncio.run(scenario()) == []


def test_total_scan_timeout_kills_tools_before_the_checkout_goes(monkeypatch, tmp_path):
    pids = hanging_tool(monkeypatch, tmp_path, "gitleaks")
    repo = tmp_path / "repo"
    repo.mkdir()
    spec = ScannerSpec("gitleaks", None, lambda ctx: core_runners.run_gitleaks_scan(ctx.repo_path))
    monkeypatch.setattr(collect, "ALL_SCANNERS", (spec,))
    monkeypatch.setattr(runner, "settings_manager", _Settings())

    async def scenario():
        await runner.process_scan_with_timeout(FakeDB(), "r", "s", str(repo), timeout_override=3)
        return survivors(started(pids))

    assert asyncio.run(scenario()) == []


def test_cancelling_the_scan_task_kills_the_whole_group(monkeypatch, tmp_path):
    """What the scan worker does when a repository scan is cancelled."""
    pids = hanging_tool(monkeypatch, tmp_path, "gitleaks")

    async def scenario():
        report = ScanExecutionReport(scan_id="s")
        job = asyncio.create_task(run_scanner_with_tracking("gitleaks", _gitleaks(tmp_path), report))
        running = await asyncio.to_thread(started, pids)
        job.cancel()
        await asyncio.gather(job, return_exceptions=True)
        return survivors(running)

    assert asyncio.run(scenario()) == []


def test_cancelling_a_live_scan_stops_its_tools_and_starts_no_more(monkeypatch, tmp_path):
    pids = hanging_tool(monkeypatch, tmp_path, "gitleaks")

    async def scenario():
        scan_control.register("live-1", timeout_s=0)
        try:
            job = asyncio.create_task(core_runners.run_gitleaks_scan(str(tmp_path)))
            running = await asyncio.to_thread(started, pids)
            assert scan_control.request_cancel("live-1")
            left = await asyncio.to_thread(survivors, running)
            pids.unlink()
            again = await asyncio.gather(
                core_runners.run_gitleaks_scan(str(tmp_path)), return_exceptions=True
            )
            await asyncio.gather(job, return_exceptions=True)
            return left, again[0], pids.exists()
        finally:
            scan_control.release("live-1")

    left, again, ran_again = asyncio.run(scenario())
    assert left == [] and isinstance(again, RuntimeError) and not ran_again


def test_a_live_scan_past_its_budget_stops_the_tool_it_is_in(monkeypatch, tmp_path):
    pids = hanging_tool(monkeypatch, tmp_path, "gitleaks")

    async def scenario():
        scan_control.register("live-2", timeout_s=2)
        try:
            await asyncio.wait_for(
                asyncio.gather(core_runners.run_gitleaks_scan(str(tmp_path)), return_exceptions=True), 20
            )
            return survivors(started(pids))
        finally:
            scan_control.release("live-2")

    assert asyncio.run(scenario()) == []


def test_tools_do_not_see_the_workers_home(monkeypatch, tmp_path):
    """platform/V2: dotfiles, tool plugins and credentials of the worker account stay unread."""
    import os

    from tests.scanner_proc_helpers import fake_tool

    seen = tmp_path / "home.txt"
    body = f'echo "$HOME|$XDG_CONFIG_HOME" > {seen}\nprintf "[]" > "$5"\n'
    fake_tool(tmp_path / "bin", "gitleaks", body)
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "workers-config"))
    report = ScanExecutionReport(scan_id="s")
    asyncio.run(run_scanner_with_tracking("gitleaks", _gitleaks(tmp_path), report))

    home, config = seen.read_text().strip().split("|")
    assert home != os.environ["HOME"] and config.startswith(home)
    assert os.path.commonpath([home, str(tmp_path)]) != str(tmp_path)
    detail = report.scanner_details["gitleaks"]
    assert detail["status"] == "success" and detail["isolation"] in ("sandbox", "env_only")
