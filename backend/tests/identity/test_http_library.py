"""Authlib prefers httpx2 over httpx; our error handling has to follow whichever it picked."""

from authlib.integrations.httpx_client import AsyncOAuth2Client

from auth.oidc.http_library import http
from tests.identity.support import signin_error


class _Unplugged(http.AsyncBaseTransport):
    async def handle_async_request(self, request):
        raise http.ConnectError("no route", request=request)


def test_should_use_the_http_library_authlib_uses():
    assert issubclass(AsyncOAuth2Client, http.AsyncClient)


def test_should_refuse_politely_when_the_provider_drops_off_before_the_callback(world):
    browser = world.browser()
    callback = world.start(browser)
    from server import app

    app.state.sso.client.app.client_kwargs["transport"] = _Unplugged()

    assert signin_error(world.finish(browser, callback)) == "provider_unreachable"
