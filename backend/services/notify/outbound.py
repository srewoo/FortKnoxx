"""The only way out for notification HTTP: resolve once, check, connect to that address.

Private addresses are reachable only for hosts the operator lists in
``FORTKNOXX_NOTIFY_PRIVATE_HOSTS``; loopback, link-local and metadata never are.
URLs are credentials here (a chat webhook URL is one), so none is logged.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
from dataclasses import dataclass

import httpx

from engines.api_testing.egress import METADATA_IPS, EgressBlocked, EgressPolicy, Resolver, system_resolver
from engines.api_testing.http import build_client
from services.notify.models import SendResult
from services.target_guard import _is_blocked_ip

# At INFO both libraries write full URLs.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)

PRIVATE_HOSTS_ENV = "FORTKNOXX_NOTIFY_PRIVATE_HOSTS"
MAX_BODY = 1_000_000
MAX_RETRY_AFTER_S = 6 * 3600.0
_NEVER = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("168.63.129.16/32"))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_HOOK_KINDS = frozenset({"slack", "teams", "webhook"})


class UnsafeDestination(ValueError):
    """The address may not be used. The message is a fixed code."""


class Unresolved(OSError):
    """The name did not resolve; worth another try."""


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes
    retry_after_s: float | None = None


def private_hosts() -> frozenset[str]:
    raw = os.environ.get(PRIVATE_HOSTS_ENV, "")
    return frozenset(h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip())


def _unwrap(address: str) -> str:
    """The IPv4 address an IPv6 form stands for: mapped, 6to4, Teredo or NAT64."""
    ip = ipaddress.ip_address(address)
    if not isinstance(ip, ipaddress.IPv6Address):
        return str(ip)
    if ip in _NAT64:
        return str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
    return str(inner or ip)


def _refused(address: str, *, private_ok: bool) -> bool:
    real = _unwrap(address)
    ip = ipaddress.ip_address(real)
    if real in METADATA_IPS or any(ip in net for net in _NEVER if net.version == ip.version):
        return True
    return _is_blocked_ip(real, allow_private=private_ok)


async def resolve_guarded(
    host: str, port: int, *, resolver: Resolver, private_ok: bool = False, timeout_s: float = 5.0
) -> str:
    """The one address to connect to; every answer for the name has to be allowed."""
    host = host.lower().rstrip(".")
    private_ok = private_ok or host in private_hosts()
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        try:
            addresses = await asyncio.wait_for(asyncio.to_thread(resolver, host, port), timeout_s)
        except (OSError, UnicodeError, TimeoutError) as exc:
            raise Unresolved("dns_failed") from exc
    if not addresses:
        raise Unresolved("dns_failed")
    if any(_refused(address, private_ok=private_ok) for address in addresses):
        raise UnsafeDestination("blocked_address")
    return addresses[0]


def retry_after_s(value: str | None) -> float | None:
    """Seconds asked for by ``Retry-After``; an HTTP date is left to our own backoff."""
    try:
        seconds = float(value or "")
    except ValueError:
        return None
    return min(seconds, MAX_RETRY_AFTER_S) if seconds >= 0 else None


def classify(kind: str, status: int, retry_after: float | None = None) -> SendResult:
    def result(outcome: str, code: str = "") -> SendResult:
        return SendResult(outcome, code or f"http_{status}", status, retry_after)  # type: ignore[arg-type]

    if 200 <= status < 300:  # no code: a success must not show as the destination's last error
        return SendResult("delivered", "", status)
    if status in (408, 409, 429) or status >= 500:
        return result("retry")
    if status in (401, 403) or (status in (404, 410) and kind in _HOOK_KINDS):
        return result("broken")
    if 300 <= status < 400:
        return result("dead", "redirect_refused")
    return result("dead")


class Outbound:
    """``resolver`` and ``inner`` are replaced in tests; the guard is not."""

    def __init__(
        self,
        *,
        resolver: Resolver = system_resolver,
        inner: httpx.AsyncBaseTransport | None = None,
        total_timeout_s: float = 15.0,
    ) -> None:
        self.resolver, self.inner, self.total_timeout_s = resolver, inner, total_timeout_s

    async def check_url(self, url: str, *, require_https: bool = False, allow_private: bool = False) -> str:
        """The pinned address for ``url``; raises ``UnsafeDestination`` or ``Unresolved``."""
        try:
            parsed = httpx.URL(url)
        except (httpx.InvalidURL, TypeError) as exc:
            raise UnsafeDestination("invalid_url") from exc
        allowed = ("https",) if require_https else ("http", "https")
        if parsed.scheme not in allowed:
            raise UnsafeDestination("https_required" if require_https else "invalid_url")
        if not parsed.host or parsed.userinfo:
            raise UnsafeDestination("invalid_url")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return await resolve_guarded(parsed.host, port, resolver=self.resolver, private_ok=allow_private)

    async def request(
        self,
        method: str,
        url: str,
        *,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        require_https: bool = False,
        allow_private: bool = False,
    ) -> Response:
        """One request: no redirects, no proxies, at most 1 MB of the answer."""
        address = await self.check_url(url, require_https=require_https, allow_private=allow_private)
        host = httpx.URL(url).host
        policy = EgressPolicy(
            scan_id="notify",
            allowed_hosts={host},
            allow_private=allow_private or host.lower().rstrip(".") in private_hosts(),
            resolver=lambda _h, _p: [address],
        )
        # identity: nothing to decompress, so a small answer cannot become a large one.
        sent = {**(headers or {}), "Accept-Encoding": "identity"}
        async with asyncio.timeout(self.total_timeout_s):
            async with build_client(policy, inner=self.inner, trust_env=False) as client:
                try:
                    async with client.stream(method, url, content=content, headers=sent) as response:
                        body = await _read_capped(response)
                except EgressBlocked as exc:
                    raise UnsafeDestination("blocked_address") from exc
        return Response(response.status_code, body, retry_after_s(response.headers.get("retry-after")))

    async def post(
        self,
        kind: str,
        url: str,
        content: bytes,
        headers: dict[str, str] | None = None,
        *,
        require_https: bool = False,
    ) -> tuple[SendResult, bytes]:
        sent = {"Content-Type": "application/json", **(headers or {})}
        return await self.call(kind, "POST", url, content=content, headers=sent, require_https=require_https)

    async def call(
        self,
        kind: str,
        method: str,
        url: str,
        *,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        require_https: bool = False,
    ) -> tuple[SendResult, bytes]:
        """One request, and what happened in our own words. The answer's body comes back
        for a caller that matches it against what it knows; it is never stored as it is."""
        try:
            response = await self.request(
                method, url, content=content, headers=headers, require_https=require_https
            )
        except UnsafeDestination as exc:
            return SendResult("broken", str(exc)), b""
        except Unresolved:
            return SendResult("retry", "dns_failed"), b""
        except (TimeoutError, httpx.TimeoutException):
            return SendResult("retry", "timeout"), b""
        except (httpx.HTTPError, OSError):
            return SendResult("retry", "network_error"), b""
        return classify(kind, response.status, response.retry_after_s), response.body

    async def deliver(
        self,
        kind: str,
        url: str,
        content: bytes,
        headers: dict[str, str] | None = None,
        *,
        require_https: bool = False,
    ) -> SendResult:
        result, _ = await self.post(kind, url, content, headers, require_https=require_https)
        return result


async def _read_capped(response: httpx.Response) -> bytes:
    if response.is_stream_consumed:  # a transport that hands over a finished response
        return response.content[:MAX_BODY]
    body = bytearray()
    async for chunk in response.aiter_raw():
        body += chunk[: MAX_BODY - len(body)]
        if len(body) >= MAX_BODY:
            break
    return bytes(body)
