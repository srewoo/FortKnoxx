"""The real govulncheck on a module with two ``main`` files; one calls a vulnerable function."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from scanners import go_reachability

pytestmark = pytest.mark.skipif(
    os.environ.get("FORTKNOXX_CONTRACT") != "1", reason="needs real scanner binaries"
)


@pytest.mark.asyncio
async def test_only_the_called_vulnerability_is_reachable():
    assert go_reachability.is_available(), "govulncheck and go must be installed"
    result = await go_reachability.analyse(str(Path(__file__).parent / "go_mini"))
    assert result.complete, result.error
    third_party = {key for key in result.called if key[1] != "stdlib"}
    assert third_party == {("GO-2021-0113", "golang.org/x/text")}
    assert ("GO-2022-1059", "golang.org/x/text") in result.known
    assert "github.com/klauspost/compress" in result.modules
