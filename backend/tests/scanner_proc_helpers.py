"""Stand-in tools that start children of their own, to prove what survives a stop."""

from __future__ import annotations

import os
import signal
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

# A grandchild that outlives a plain ``child.kill()``, then the child itself hangs.
HANGS = "sleep 300 &\necho $! >> {pids}\nsleep 300 &\necho $! >> {pids}\necho $$ >> {pids}\nwait\n"
# The same, ignoring TERM (the children inherit that): only KILL ends it.
STUBBORN = "trap '' TERM\n" + HANGS
_WATCHDOG_S = 45
_pid_files: list[Path] = []


def _kill_recorded() -> list[int]:
    killed = []
    for path in _pid_files:
        for pid in [int(x) for x in path.read_text().split()] if path.exists() else []:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                continue
            killed.append(pid)
    return killed


@pytest.fixture(autouse=True)
def watchdog() -> Iterator[None]:
    """A broken stop must fail the test, not hang it or leave ``sleep 300`` behind."""
    fired: list[int] = []
    timer = threading.Timer(_WATCHDOG_S, lambda: fired.extend(_kill_recorded()))
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()
        _kill_recorded()
        _pid_files.clear()
    assert not fired, f"the stand-in tool had to be killed after {_WATCHDOG_S}s: {fired}"


def fake_tool(directory: Path, name: str, body: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    tool = directory / name
    tool.write_text("#!/bin/sh\n" + body)
    tool.chmod(0o755)
    return tool


def hanging_tool(monkeypatch, tmp_path: Path, name: str, body: str = HANGS) -> Path:
    """Put a hanging ``name`` first on PATH; returns the file its process ids go to."""
    pids = tmp_path / f"{name}.pids"
    _pid_files.append(pids)
    fake_tool(tmp_path / "bin", name, body.format(pids=pids))
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}")
    return pids


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def started(pids: Path, count: int = 3, wait_s: float = 10) -> list[int]:
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        found = [int(x) for x in pids.read_text().split()] if pids.exists() else []
        if len(found) >= count:
            return found
        time.sleep(0.02)
    raise AssertionError(f"the tool did not start: {pids}")


def survivors(pids: list[int], wait_s: float = 6) -> list[int]:
    """Those still running after ``wait_s``. Kills them, so a failing test leaves nothing behind."""
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline and any(map(_alive, pids)):
        time.sleep(0.05)
    left = [p for p in pids if _alive(p)]
    for pid in left:
        os.kill(pid, 9)
    return left
