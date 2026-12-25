"""How many scanners one scan runs at the same time."""

from __future__ import annotations

import asyncio

import pytest

from services.scan_pipeline import schedule


def _peak(names: list[str], capacity: int) -> list[set[str]]:
    seen: list[set[str]] = []

    async def scenario():
        slots, inside = schedule.Slots(capacity), set()

        async def one(name):
            async with slots.hold(name):
                inside.add(name)
                seen.append(set(inside))
                await asyncio.sleep(0.01)
                inside.discard(name)

        await asyncio.wait_for(asyncio.gather(*(one(n) for n in names)), 5)

    asyncio.run(scenario())
    return seen


def test_heavy_tools_take_two_places():
    assert {"semgrep", "trivy"} not in _peak(["semgrep", "trivy", "flake8"], 3)
    assert max(len(s) for s in _peak(["semgrep", "flake8", "radon"], 3)) == 2


def test_tools_that_write_into_the_checkout_run_alone():
    assert all(len(s) == 1 for s in _peak(["pyre", "flake8", "gosec", "radon"], 8) if s & {"pyre", "gosec"})


def test_a_capacity_of_one_still_runs_everything():
    assert len(_peak(["semgrep", "codeql", "flake8"], 1)) == 3


def test_the_default_is_bounded_and_the_setting_wins(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_SCANNER_CONCURRENCY", raising=False)
    assert 3 <= schedule.configured_concurrency() <= 8
    monkeypatch.setenv("FORTKNOXX_SCANNER_CONCURRENCY", "1")
    assert schedule.configured_concurrency() == 1
    monkeypatch.setenv("FORTKNOXX_SCANNER_CONCURRENCY", "many")
    with pytest.raises(OSError, match="FORTKNOXX_SCANNER_CONCURRENCY"):
        schedule.configured_concurrency()
