"""A repository's settings file must not stall the worker, whatever is in it."""

from __future__ import annotations

import asyncio
import time

from scanners import repo_controls
from scanners.control_entries import count_entries
from services.scan_pipeline import collect
from services.scan_pipeline.spec import ScannerSpec
from services.scan_pipeline.tracking import ScanContext
from utils.scanner_health import ScanExecutionReport


def _alias_bomb(levels: int = 8) -> str:
    lines = ["a0: &a0 {x: [1]}"]
    for i in range(1, levels + 1):
        aliases = ", ".join(f"k{n}: *a{i - 1}" for n in range(10))
        lines.append(f"a{i}: &a{i} {{{aliases}}}")
    return "\n".join(lines) + "\n"


def test_an_alias_bomb_is_not_expanded(tmp_path):
    (tmp_path / ".checkov.yaml").write_text(_alias_bomb())
    started = time.monotonic()
    (control,) = repo_controls.suppression_files(str(tmp_path))
    assert time.monotonic() - started < 2
    assert control.entries is None


def test_merge_keys_are_not_expanded(tmp_path):
    text = "a0: &a0 {x: 1}\n" + "".join(
        f"a{i}: &a{i} {{<<: [{', '.join([f'*a{i - 1}'] * 10)}]}}\n" for i in range(1, 9)
    )
    (tmp_path / "a.yaml").write_text(text)
    started = time.monotonic()
    assert count_entries(tmp_path / "a.yaml") is None
    assert time.monotonic() - started < 2


def test_deeply_nested_documents_are_counted_without_recursion(tmp_path):
    (tmp_path / "kics.config").write_text("x\n")
    (tmp_path / "a.json").write_text('{"a":' * 900 + "[1,2]" + "}" * 900)
    assert count_entries(tmp_path / "a.json") in (2, 1)


def test_counting_does_not_block_the_event_loop(tmp_path, monkeypatch):
    (tmp_path / ".trivyignore").write_text("CVE-2019-19844\n")
    monkeypatch.setattr(repo_controls, "count_entries", lambda _p: time.sleep(0.5) or 1)
    ticks: list[float] = []

    async def heartbeat():
        while True:
            ticks.append(time.monotonic())
            await asyncio.sleep(0.02)

    async def nothing(_ctx):
        return []

    async def go():
        beat = asyncio.create_task(heartbeat())
        await asyncio.sleep(0.05)
        report = ScanExecutionReport(scan_id="s")
        ctx = ScanContext("r", "s", str(tmp_path), object(), None, None, report)
        await collect.run_spec(ScannerSpec("trivy", None, nothing), ctx)
        await asyncio.sleep(0.05)
        beat.cancel()
        return report

    report = asyncio.run(go())
    assert max(b - a for a, b in zip(ticks, ticks[1:])) < 0.3
    assert report.scanner_details["trivy"]["warnings"]


def test_the_named_files_are_capped(tmp_path):
    for i in range(60):
        (tmp_path / f"d{i}").mkdir()
        (tmp_path / f"d{i}" / "osv-scanner.toml").write_text("[[IgnoredVulns]]\nid = 'GO-1'\n")
    found = repo_controls.report_repo_controls("osv_scanner", str(tmp_path))
    assert len(found) == 21 and "40 more" in found[-1]
