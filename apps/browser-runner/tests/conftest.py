"""Real Chromium against fixture apps on 127.0.0.1; skipped when Playwright is not installed."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from login_app import LoginApp, serve  # noqa: E402


@pytest.fixture(scope="session")
def chromium() -> None:
    pytest.importorskip("playwright", reason="playwright is not installed in this environment")


@pytest.fixture
def app():
    with serve(LoginApp()) as running:
        yield running


@pytest.fixture
def other():
    """A second server on its own host name: an identity provider, or somewhere off limits."""
    with serve(LoginApp()) as running:
        yield running
