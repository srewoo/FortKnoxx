"""Cancelling a live scan stops its traffic and sticks (services/scan_control.py).

Before this, cancel only wrote ``cancelled`` into Mongo: the running scan kept
sending requests and then overwrote the status with its own ``completed``.
"""

from __future__ import annotations

import socket
from typing import Any

import httpx
import pytest

from engines.api_testing.egress import EgressBlocked, EgressPolicy
from engines.api_testing.http import build_client, policy_of
from services import scan_control
from services.dast_orchestrator import run_dast_scan
from services.scan_control import ScanAborted, ScanControl


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class _Scans:
    """Enough of a Mongo collection to show the conditional terminal write."""

    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self.docs = docs

    def _matches(self, doc: dict[str, Any], query: dict[str, Any]) -> bool:
        for key, want in query.items():
            value = doc.get(key)
            if isinstance(want, dict) and "$nin" in want:
                if value in list(want["$nin"]):
                    return False
            elif value != want:
                return False
        return True

    async def find_one(self, query=None, projection=None):
        return next((dict(d) for d in self.docs if self._matches(d, query or {})), None)

    async def update_one(self, query, update):
        matched = [d for d in self.docs if self._matches(d, query or {})]
        for doc in matched:
            doc.update(update.get("$set", {}))

        class _Result:
            matched_count = len(matched)

        return _Result()

    async def insert_many(self, docs):
        self.docs.extend(dict(d) for d in docs)

    def find(self, query=None, projection=None):
        docs = [dict(d) for d in self.docs]

        class _Cursor:
            async def to_list(self, _n=100):
                return docs

        return _Cursor()


class _Db:
    def __init__(self, scan: dict[str, Any]) -> None:
        self.scans = _Scans([scan])
        self.vulnerabilities = _Scans([])
        self.repositories = _Scans([{"id": scan["repo_id"]}])
        self.route_coverage = _Scans([])
        self.webhooks = _Scans([])

    def __getattr__(self, _name: str) -> Any:  # any other collection is empty
        return _Scans([])


def test_cancel_stops_egress_at_once_and_aborts_at_the_next_checkpoint():
    control = ScanControl(scan_id="s1", timeout_s=0)
    policy = EgressPolicy(scan_id="s1", allowed_hosts={"example.com"})
    control.bind(policy.stop)

    control.cancel()

    assert policy.stopped is True
    with pytest.raises(EgressBlocked):
        policy.resolve_pinned("example.com", 443)
    with pytest.raises(ScanAborted) as stop:
        control.raise_if_stopped("ZAP")
    assert stop.value.state == "cancelled"
    assert "before ZAP" in str(stop.value)


def test_a_policy_bound_after_the_cancel_is_stopped_immediately():
    control = ScanControl(scan_id="s1", timeout_s=0)
    control.cancel()
    policy = EgressPolicy(scan_id="s1", allowed_hosts={"example.com"})

    control.bind(policy.stop)

    assert policy.stopped is True


def test_a_scan_past_its_budget_stops_itself_as_timed_out():
    clock = _Clock()
    control = ScanControl(scan_id="s1", timeout_s=60, clock=clock, started_at=0.0)

    control.raise_if_stopped()  # inside the budget: no stop
    clock.now = 61.0

    with pytest.raises(ScanAborted) as stop:
        control.raise_if_stopped()
    assert stop.value.state == "timed_out"
    assert control.remaining_s() == 0.0


def test_bind_client_reaches_the_policy_behind_a_guarded_client():
    policy = EgressPolicy(scan_id="s1", allowed_hosts={"example.com"})
    client = build_client(policy)
    control = ScanControl(scan_id="s1", timeout_s=0)

    control.bind_client(client)
    control.cancel()

    assert policy_of(client) is policy
    assert policy.stopped is True


def test_bind_client_ignores_a_plain_client():
    control = ScanControl(scan_id="s1", timeout_s=0)
    control.bind_client(httpx.AsyncClient())  # no guarded transport: nothing to bind
    assert policy_of(httpx.AsyncClient()) is None


@pytest.mark.asyncio
async def test_checkpoint_honours_a_cancel_made_in_another_process():
    db = _Db({"id": "s1", "repo_id": "r1", "status": "cancelled"})
    control = ScanControl(scan_id="s1", timeout_s=0)
    policy = EgressPolicy(scan_id="s1", allowed_hosts={"example.com"})
    control.bind(policy.stop)

    with pytest.raises(ScanAborted) as stop:
        await control.checkpoint(db, "Nuclei")

    assert stop.value.state == "cancelled"
    assert policy.stopped is True


@pytest.mark.asyncio
async def test_checkpoint_does_not_read_the_database_on_every_stage():
    db = _Db({"id": "s1", "repo_id": "r1", "status": "running"})
    reads = 0
    find_one = db.scans.find_one

    async def counted(query=None, projection=None):
        nonlocal reads
        reads += 1
        return await find_one(query, projection)

    db.scans.find_one = counted  # type: ignore[assignment]
    clock = _Clock()
    control = ScanControl(scan_id="s1", timeout_s=0, clock=clock, started_at=0.0)

    for _ in range(5):
        await control.checkpoint(db, "stage")

    assert reads == 1


@pytest.mark.asyncio
async def test_registry_signals_a_running_scan_and_forgets_it_afterwards():
    control = scan_control.register("s1", timeout_s=0)

    assert scan_control.request_cancel("s1") is True
    assert control.cancelled is True
    assert scan_control.active_scan_ids() == ["s1"]

    scan_control.release("s1")
    assert scan_control.request_cancel("s1") is False


@pytest.mark.asyncio
async def test_a_cancelled_scan_stops_before_sending_anything(monkeypatch):
    """The cancel lands while the scan is queued: no request reaches the target."""
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(200, text="ok")

    db = _Db({"id": "s1", "repo_id": "r1", "status": "queued"})
    policy = EgressPolicy(scan_id="s1", allowed_hosts={"example.com"})
    client = build_client(policy, inner=httpx.MockTransport(handler))
    control = scan_control.register("s1", timeout_s=0)
    control.cancel()

    result = await run_dast_scan(
        db,
        scan_id="s1",
        repo_id="r1",
        target_url="https://example.com",
        http_client=client,
        control=control,
    )

    assert result["status"] == "cancelled"
    assert sent == []
    assert db.scans.docs[0]["status"] == "cancelled"
    assert db.scans.docs[0]["scan_completeness"] == "PARTIAL"
    assert scan_control.request_cancel("s1") is False  # released on the way out


@pytest.mark.asyncio
async def test_a_finishing_scan_never_overwrites_a_cancelled_verdict(monkeypatch):
    """The cancel lands during the last stage; the scan must not report completed."""
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )

    db = _Db({"id": "s1", "repo_id": "r1", "status": "queued"})

    def handler(request: httpx.Request) -> httpx.Response:
        # An operator cancels in another worker while the scan is mid-flight.
        db.scans.docs[0]["status"] = "cancelled"
        return httpx.Response(200, headers={"Server": "uvicorn"}, text="hello")

    policy = EgressPolicy(scan_id="s1", allowed_hosts={"example.com"})
    client = build_client(policy, inner=httpx.MockTransport(handler))
    # A control that never checks again: the scan runs to the end and still loses the race.
    control = ScanControl(scan_id="s1", timeout_s=0, _last_db_check=float("inf"))

    result = await run_dast_scan(
        db,
        scan_id="s1",
        repo_id="r1",
        target_url="https://example.com",
        http_client=client,
        control=control,
    )

    assert result["status"] == "cancelled"
    assert db.scans.docs[0]["status"] == "cancelled"
