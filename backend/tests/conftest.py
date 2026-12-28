"""Test configuration shared across the suite.

WHY: pytest discovers tests starting from `backend/tests/`, but the
imports under test (`server`, `llm.model_registry`, …) live in
`backend/`. Adding the parent dir to sys.path here keeps the package
layout simple — no editable install required, no PYTHONPATH magic in
CI.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from utils import live_guard  # noqa: E402 - needs the path set above


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", "live_target: the test may start live-testing tools against any target"
    )


@pytest.fixture(autouse=True)
def _no_live_targets(request: pytest.FixtureRequest) -> Iterator[None]:
    """No test starts a live-testing tool against another machine, through the launcher or past it."""
    if request.node.get_closest_marker("live_target"):
        yield
        return
    start = subprocess.Popen.__init__
    before = os.environ.get(live_guard.SWITCH)

    def guarded(self: subprocess.Popen, args, *rest, **options) -> None:  # noqa: ANN001
        live_guard.check([args] if isinstance(args, os.PathLike) else args)
        start(self, args, *rest, **options)

    os.environ[live_guard.SWITCH] = request.node.nodeid
    subprocess.Popen.__init__ = guarded  # asyncio's subprocesses start through it too
    try:
        yield
    finally:
        subprocess.Popen.__init__ = start
        if before is None:
            os.environ.pop(live_guard.SWITCH, None)
        else:
            os.environ[live_guard.SWITCH] = before


@pytest.fixture
def remote_on_disk(monkeypatch: pytest.MonkeyPatch) -> None:
    """For tests whose Git server is a folder: the sandbox rightly hides it from git, as it
    does every folder but the checkout. A real remote is reached over the network."""
    monkeypatch.setenv("FORTKNOXX_SCANNER_SANDBOX", "off")


@pytest.fixture
def stand_in_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    """For tests whose tool is a script in the test's folder, or reports through a file there:
    the sandbox's private /tmp hides that folder. test_scanner_sandbox.py covers the sandbox."""
    monkeypatch.setenv("FORTKNOXX_SCANNER_SANDBOX", "off")


@pytest.fixture(autouse=True)
def _fresh_login_records(request: pytest.FixtureRequest) -> Iterator[None]:
    """A scan keeps how a login turned out on the user's configuration. Tests share those
    configurations as module constants, so one test's verdict must not reach the next."""
    yield
    helpers = [module for name, module in list(sys.modules.items()) if name.startswith("tests.")]
    for module in (request.module, *helpers):
        for value in list(vars(module).values()):
            if isinstance(value, dict):
                value.pop("login_record", None)
