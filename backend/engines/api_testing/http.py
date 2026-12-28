"""Shared HTTP client for live API tests (PRD Part II task 2.6).

Every probe request goes through ``GuardedTransport``:

1. ``EgressPolicy.resolve_pinned`` — allowlist + DNS pin; the request is
   rewritten to connect to the pinned IP, with the original ``Host`` header
   and TLS SNI (``sni_hostname``), so certificate checks still use the name
   and a later rebinding cannot redirect the connection.
2. Rate limit and 5xx back-off.
3. ``X-FortKnoxx-Scan: <scan_id>`` marker on every request, so target
   owners can identify and filter scan traffic.

Redirects are never followed automatically: each hop would need its own
policy decision, and probes interpret 3xx themselves.
"""

from __future__ import annotations

import time
from typing import Any, Protocol

import httpx

from engines.api_testing.egress import EgressBlocked, EgressPolicy
from engines.api_testing.ledger import RequestLedger, current_tags
from services.audit_writer import record_audit

SCAN_MARKER_HEADER = "X-FortKnoxx-Scan"
ANSWERED_IN = "fkx_answered_in_s"  # response extension: seconds between sending and the answer
_OBSERVE_MAX_BYTES = 2_000_000


class ResponseObserver(Protocol):
    """Passive check fed every response (canary search, data-exposure detectors)."""

    def observe(self, request: httpx.Request, response: httpx.Response, tags: dict[str, str]) -> None: ...


class GuardedTransport(httpx.AsyncBaseTransport):
    def __init__(self, policy: EgressPolicy, inner: httpx.AsyncBaseTransport | None = None,
                 ledger: RequestLedger | None = None,
                 observers: list[ResponseObserver] | None = None) -> None:
        self.policy = policy
        self.inner = inner or httpx.AsyncHTTPTransport(retries=0)
        self.ledger = ledger
        self.observers = observers if observers is not None else []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host, path, method = request.url.host, request.url.path, request.method
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        try:
            address = self.policy.resolve_pinned(host, port)
        except EgressBlocked as exc:
            # Blocks go to the audit log; allowed requests are JSON log lines only.
            await record_audit(action="egress.block", target_type="scan", target_id=self.policy.scan_id,
                               diff={"host": host, "reason": str(exc)})
            raise
        if self.policy.is_gone(host):
            raise httpx.ConnectError("the target stopped answering; request not sent", request=request)
        await self.policy.before_send(host)

        request.headers[SCAN_MARKER_HEADER] = self.policy.scan_id
        if address != host:
            request.headers["Host"] = request.url.netloc.decode("ascii")
            if request.url.scheme == "https":
                request.extensions = {**request.extensions, "sni_hostname": host}
            request.url = request.url.copy_with(host=address)
        sent_at = time.perf_counter()
        try:
            response = await self.inner.handle_async_request(request)
        except (httpx.ConnectError, httpx.ConnectTimeout):  # not a slow or reset answer: those are not a lost target
            self.policy.connection_failed(host)
            if self.ledger is not None:
                self.ledger.target_lost = self.policy.lost
            raise
        # How long the target took, without this client's own pauses: what a timing proof must measure.
        response.extensions[ANSWERED_IN] = time.perf_counter() - sent_at
        self.policy.after_response(host, response.status_code, f"{method} {path}")
        if self.ledger is not None:  # task 2.3: the ledger records what was actually sent
            self.ledger.record(method, path, response.status_code)
        if self.observers:
            await self._notify(request, response)
        return response

    async def _notify(self, request: httpx.Request, response: httpx.Response) -> None:
        declared = int(response.headers.get("content-length") or 0)
        if declared > _OBSERVE_MAX_BYTES:
            return
        await response.aread()  # buffered once; the caller still reads response.content
        tags = current_tags()
        for observer in self.observers:
            observer.observe(request, response, tags)

    async def aclose(self) -> None:
        await self.inner.aclose()


class _NoPersistCookies(httpx.Cookies):
    """A cookie jar that never stores response cookies.

    httpx stores every ``Set-Cookie`` in the client's jar and sends it on later
    requests. Probes share one client across identities, so a stored cookie
    would leak user A's session into user B's request and void the swap.
    Identities carry their cookies explicitly instead.
    """

    def extract_cookies(self, response: httpx.Response) -> None:
        return None


def build_client(
    policy: EgressPolicy,
    *,
    timeout_s: float = 10.0,
    inner: httpx.AsyncBaseTransport | None = None,
    ledger: RequestLedger | None = None,
    observers: list[ResponseObserver] | None = None,
    **kwargs: Any,
) -> httpx.AsyncClient:
    """An ``httpx.AsyncClient`` whose every request is checked by ``policy``."""
    client = httpx.AsyncClient(
        transport=GuardedTransport(policy, inner, ledger, observers),
        timeout=timeout_s,
        follow_redirects=False,
        **kwargs,
    )
    client._cookies = _NoPersistCookies()  # see _NoPersistCookies; guarded by a unit test
    return client


def add_observer(client: httpx.AsyncClient, observer: ResponseObserver) -> bool:
    """Attach a passive observer to a guarded client; ``False`` for any other client."""
    transport = getattr(client, "_transport", None)
    if isinstance(transport, GuardedTransport):
        transport.observers.append(observer)
        return True
    return False


def policy_of(client: httpx.AsyncClient | None) -> EgressPolicy | None:
    """The egress policy behind a guarded client; ``None`` for any other client.

    Lets a scan's stop control reach the kill switch of the client it was handed,
    without the orchestrator having to carry the policy object around.
    """
    transport = getattr(client, "_transport", None)
    return transport.policy if isinstance(transport, GuardedTransport) else None
