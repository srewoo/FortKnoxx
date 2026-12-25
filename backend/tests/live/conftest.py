from __future__ import annotations

import pytest

from tests.live.support import no_subprocesses, public_dns


@pytest.fixture(autouse=True)
def _sealed(monkeypatch: pytest.MonkeyPatch) -> None:
    public_dns(monkeypatch)
    no_subprocesses(monkeypatch)
