"""How a wrapper reports that it could not check something."""

from __future__ import annotations

import asyncio
import subprocess

import pytest

from scanners.problems import cap, json_of, output_of, scan_problem, start_collecting


def _result(code=0, out="", err=""):
    return subprocess.CompletedProcess(["x"], code, out, err)


def test_formatting_and_length():
    found = start_collecting()
    scan_problem("bad %s", "file")
    scan_problem("100% broken")
    scan_problem("x" * 1000)
    assert found[:2] == ["bad file", "100% broken"] and len(found[2]) == 500


def test_exit_codes_that_mean_findings_are_fine():
    found = start_collecting()
    assert output_of(_result(1, "out"), "tool", ok=(0, 1)) == "out" and found == []
    assert output_of(_result(2, "partial", "boom"), "tool", ok=(0, 1)) == "partial"
    assert found == ["tool exited 2: boom"]


@pytest.mark.parametrize(
    ("result", "value", "count"),
    [
        (_result(0, '{"a": 1}'), {"a": 1}, 0),
        (_result(0, ""), None, 1),
        (_result(0, "not json"), None, 1),
        (_result(3, "", "boom"), None, 1),  # one cause, one message
        (_result(0, b'{"a": 1}'), {"a": 1}, 0),
    ],
)
def test_json_reports(result, value, count):
    found = start_collecting()
    assert json_of(result, "tool") == value and len(found) == count


def test_a_limit_is_mentioned_only_if_it_cuts():
    found = start_collecting()
    assert cap([1, 2], 2, "tool") == [1, 2] and found == []
    assert cap([1, 2, 3], 2, "tool") == [1, 2] and found == ["tool checked only 2 of 3 files"]


@pytest.mark.asyncio
async def test_scanners_running_at_the_same_time_do_not_mix():
    async def scanner(name):
        found = start_collecting()
        await asyncio.sleep(0)
        await asyncio.to_thread(scan_problem, name)
        return found

    assert await asyncio.gather(*(asyncio.create_task(scanner(n)) for n in "ab")) == [["a"], ["b"]]
