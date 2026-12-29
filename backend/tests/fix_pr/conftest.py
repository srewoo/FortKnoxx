from __future__ import annotations

import pytest

from tests.fix_pr.support import FakeHost, Remote


@pytest.fixture
def remote(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path / "clones"))
    return Remote(tmp_path)


@pytest.fixture
def fake(remote):
    host = FakeHost(remote)
    yield host
    host.close()
