"""Shared fixtures for the benchmark harness tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# The harness lives in the repository root, one level above the backend package.
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """No harness test may reach the Semgrep registry: recording pack digests downloads every
    pack. A test about the registry turns it back on and points it at 127.0.0.1."""
    monkeypatch.setenv("FORTKNOXX_SEMGREP_REGISTRY", "0")
    monkeypatch.setenv("SEMGREP_ENABLE_VERSION_CHECK", "0")
