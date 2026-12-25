"""Unit 4: the only way out for HTTP. The real guard runs; nothing leaves the process."""

from __future__ import annotations

import asyncio
import logging

import httpx
import pytest

from services.notify.outbound import Outbound, UnsafeDestination, classify, retry_after_s

PUBLIC = "93.184.216.34"


def _resolver(*addresses):
    return lambda host, port: list(addresses)


def _app(status=200, headers=None, body=b"ok", seen=None):
    def handle(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        return httpx.Response(status, headers=headers or {}, content=body)

    return httpx.MockTransport(handle)


BLOCKED = [
    "127.0.0.1",
    "169.254.169.254",
    "::ffff:169.254.169.254",
    "::ffff:100.100.100.200",
    "::ffff:127.0.0.1",
    "64:ff9b::a9fe:a9fe",  # NAT64 form of the metadata address
    "2002:a9fe:a9fe::1",  # 6to4 form of it
    "100.64.0.1",
    "100.100.100.200",
    "168.63.129.16",
    "10.1.2.3",
    "192.168.0.1",
    "::1",
    "0.0.0.0",
    "fd00:ec2::254",
]


@pytest.mark.parametrize("address", BLOCKED)
@pytest.mark.asyncio
async def test_internal_addresses_are_blocked(address):
    seen: list = []
    out = Outbound(resolver=_resolver(address), inner=_app(seen=seen))
    with pytest.raises(UnsafeDestination):
        await out.request("POST", "https://hooks.example.com/x", content=b"{}")
    assert seen == []


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1/x", "http://[::ffff:100.100.100.200]/latest", "http://169.254.169.254/x",
     "file:///etc/passwd", "https://user:pw@hooks.example.com/x", "https:///nohost", "gopher://x/1"],
)  # fmt: skip
@pytest.mark.asyncio
async def test_unsafe_urls_are_refused(url):
    out = Outbound(resolver=_resolver(PUBLIC), inner=_app())
    with pytest.raises(UnsafeDestination):
        await out.check_url(url)


@pytest.mark.asyncio
async def test_https_can_be_required():
    out = Outbound(resolver=_resolver(PUBLIC), inner=_app())
    await out.check_url("http://hooks.example.com/x")
    with pytest.raises(UnsafeDestination):
        await out.check_url("http://hooks.example.com/x", require_https=True)


@pytest.mark.asyncio
async def test_private_hosts_only_when_the_operator_lists_them(monkeypatch):
    out = Outbound(resolver=_resolver("10.1.2.3"), inner=_app())
    with pytest.raises(UnsafeDestination):
        await out.check_url("https://jira.corp.internal/x")
    monkeypatch.setenv("FORTKNOXX_NOTIFY_PRIVATE_HOSTS", "jira.corp.internal, other")
    await out.check_url("https://jira.corp.internal/x")
    with pytest.raises(UnsafeDestination):
        await out.check_url("https://jira2.corp.internal/x")


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "100.64.0.1"])
@pytest.mark.asyncio
async def test_listing_a_host_never_opens_loopback_or_metadata(monkeypatch, address):
    monkeypatch.setenv("FORTKNOXX_NOTIFY_PRIVATE_HOSTS", "sneaky.example.com")
    out = Outbound(resolver=_resolver(address), inner=_app())
    with pytest.raises(UnsafeDestination):
        await out.check_url("https://sneaky.example.com/x")


@pytest.mark.asyncio
async def test_one_resolution_is_used_for_the_check_and_the_connection():
    """A name that answers differently the second time (rebinding) gets no second lookup."""
    answers, seen = [[PUBLIC], ["127.0.0.1"]], []
    out = Outbound(resolver=lambda h, p: answers.pop(0), inner=_app(seen=seen))
    response = await out.request("POST", "https://rebind.example.com/x", content=b"{}")
    assert response.status == 200 and seen[0].url.host == PUBLIC and len(answers) == 1


@pytest.mark.asyncio
async def test_redirects_are_returned_not_followed():
    seen: list = []
    out = Outbound(resolver=_resolver(PUBLIC), inner=_app(302, {"location": "http://127.0.0.1/"}, seen=seen))
    response = await out.request("GET", "https://a.example.com/")
    assert response.status == 302 and len(seen) == 1
    assert classify("webhook", response.status).outcome == "dead"


@pytest.mark.asyncio
async def test_the_response_is_cut_at_one_megabyte():
    out = Outbound(resolver=_resolver(PUBLIC), inner=_app(body=b"x" * 3_000_000))
    assert len((await out.request("GET", "https://a.example.com/")).body) == 1_000_000


@pytest.mark.asyncio
async def test_an_endless_streamed_answer_is_not_read_to_the_end():
    sent = []

    async def forever():
        while True:
            sent.append(1)
            yield b"x" * 65536

    out = Outbound(
        resolver=_resolver(PUBLIC),
        inner=httpx.MockTransport(lambda r: httpx.Response(200, content=forever())),
    )
    assert len((await out.request("GET", "https://a.example.com/")).body) == 1_000_000
    assert len(sent) < 20


@pytest.mark.asyncio
async def test_urls_are_not_logged(caplog):
    caplog.set_level(logging.DEBUG)
    out = Outbound(resolver=_resolver(PUBLIC), inner=_app())
    await out.request("POST", "https://hooks.example.com/services/T000/SECRETPART", content=b"{}")
    assert "SECRETPART" not in caplog.text
    assert logging.getLogger("httpx").level >= logging.WARNING
    assert logging.getLogger("httpcore").level >= logging.WARNING


@pytest.mark.parametrize(
    ("kind", "status", "outcome"),
    [
        ("webhook", 204, "delivered"), ("slack", 200, "delivered"),
        ("slack", 408, "retry"), ("slack", 409, "retry"), ("teams", 429, "retry"), ("jira", 503, "retry"),
        ("webhook", 400, "dead"), ("webhook", 413, "dead"), ("webhook", 422, "dead"), ("webhook", 405, "dead"),
        ("webhook", 302, "dead"),
        ("jira", 401, "broken"), ("slack", 403, "broken"), ("slack", 404, "broken"),
        ("teams", 410, "broken"), ("webhook", 404, "broken"), ("jira", 404, "dead"),
    ],
)  # fmt: skip
def test_status_handling(kind, status, outcome):
    result = classify(kind, status)
    assert result.outcome == outcome and result.http_status == status


@pytest.mark.parametrize(
    ("value", "seconds"),
    [("30", 30.0), ("-5", None), ("soon", None), (None, None), ("999999999", 21600.0), ("nan", None)],
)
def test_retry_after(value, seconds):
    assert retry_after_s(value) == seconds


@pytest.mark.asyncio
async def test_deliver_reports_why_nothing_arrived():
    def refuse(request):
        raise httpx.ConnectError("boom https://hooks.example.com/SECRETPART", request=request)

    async def slow(request):
        await asyncio.sleep(5)
        return httpx.Response(200)

    url = "https://hooks.example.com/SECRETPART"
    down = Outbound(resolver=_resolver(PUBLIC), inner=httpx.MockTransport(refuse))
    assert (await down.deliver("slack", url, b"{}")).code == "network_error"
    slow_out = Outbound(resolver=_resolver(PUBLIC), inner=httpx.MockTransport(slow), total_timeout_s=0.05)
    assert (await slow_out.deliver("slack", url, b"{}")).code == "timeout"
    internal = Outbound(resolver=_resolver("127.0.0.1"), inner=_app())
    result = await internal.deliver("slack", url, b"{}")
    assert (result.outcome, result.code) == ("broken", "blocked_address")

    def no_dns(host, port):
        raise OSError("no such host")

    result = await Outbound(resolver=no_dns, inner=_app()).deliver("slack", url, b"{}")
    assert (result.outcome, result.code) == ("retry", "dns_failed")


@pytest.mark.asyncio
async def test_retry_after_reaches_the_result():
    out = Outbound(resolver=_resolver(PUBLIC), inner=_app(429, {"retry-after": "120"}))
    result = await out.deliver("slack", "https://hooks.slack.com/x", b"{}")
    assert result.outcome == "retry" and result.retry_after_s == 120.0
