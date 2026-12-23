"""Git tokens are checked against the right API, with an honest reason on failure."""

from __future__ import annotations

import httpx
import pytest

from services import credential_checks as checks
from settings.git_integration import GitIntegrationService
from settings.models import GitProvider


@pytest.fixture
def respond(monkeypatch):
    seen = []

    def install(response):
        def handle(request):
            seen.append(request)
            if isinstance(response, Exception):
                raise response
            return response

        monkeypatch.setattr(
            checks, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(handle))
        )
        return seen

    return install


async def _connect(provider, base_url=None):
    return await GitIntegrationService().connect_integration(provider, "n", " tok-1 ", base_url)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "base", ["https://git.corp.io", "https://git.corp.io/", "https://git.corp.io/api/v4"]
)
async def test_self_hosted_gitlab_url_gets_the_api_path(respond, base):
    seen = respond(httpx.Response(200, json={"id": 1, "username": "u"}))
    result = await _connect(GitProvider.GITLAB, base)
    assert result["success"] and result["username"] == "u"
    assert str(seen[0].url) == "https://git.corp.io/api/v4/user"
    assert seen[0].headers["private-token"] == "tok-1"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "reason"),
    [
        (httpx.Response(401), "rejected"),
        (httpx.Response(500), "HTTP 500"),
        (httpx.ConnectError("x"), "Could not reach"),
        (httpx.Response(200, text="<html>"), "did not answer like"),
    ],
)
async def test_failure_reasons(respond, response, reason):
    respond(response)
    for provider in GitProvider:
        result = await _connect(provider)
        assert not result["success"] and reason in result["error"]
