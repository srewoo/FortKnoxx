"""A guarded client and a stand-in broker for browser-login tests.

The broker stand-in replaces Docker only. ``run_job`` decides what the
"container" does with the job directory: write a result by hand, or start the
real runner.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from engines.api_testing.egress import EgressPolicy
from engines.api_testing.http import build_client
from services.scanner_broker import BrokerRunResult, ScannerBrokerClient

ADDRESSES = {"app.test": "10.1.2.3", "idp.test": "93.184.216.34"}
ENV = "engines.api_testing.browser.login.broker_from_env"


def resolver(host: str, _port: int) -> list[str]:
    return [ADDRESSES[host]]


def guarded(handler: Callable[[httpx.Request], httpx.Response], **policy: Any) -> httpx.AsyncClient:
    rules = EgressPolicy(scan_id="scan-1", allowed_hosts={"app.test"}, allow_private=True, rate_per_s=1000,
                         burst=1000, resolver=resolver, **policy)  # fmt: skip
    return build_client(rules, inner=httpx.MockTransport(handler))


class Broker(ScannerBrokerClient):
    profile = "browser"

    def __init__(self, root: Path, run_job: Callable[[Path], None]) -> None:
        super().__init__("http://broker.invalid", "token", root)
        self.run_job = run_job
        self.jobs: list[dict[str, Any]] = []
        self.stopped: list[str] = []

    async def run(self, profile: str, job_dir: Path, args: list[str], *, timeout_s: int) -> BrokerRunResult:
        assert (profile, args) == (self.profile, ["/job"])
        self.jobs.append(json.loads((job_dir / "job.json").read_text()))
        self.run_job(job_dir)
        return BrokerRunResult(0, False, "", "")

    async def stop(self, profile: str, job_dir: Path) -> None:
        self.stopped.append(job_dir.name)


def writes(result: dict[str, Any]) -> Callable[[Path], None]:
    return lambda job_dir: (job_dir / "result.json").write_text(json.dumps(result)) and None


RECIPE = {"kind": "browser_login", "login_url": "http://app.test/login", "username": "alice@example.test",
          "password": "correct horse 42!", "check_url": "http://app.test/api/me"}  # fmt: skip
OK = {"version": 1, "outcome": "ok", "headers": {"authorization": "Bearer tok-1"}, "sandboxed": True}


def app_api(request: httpx.Request) -> httpx.Response:
    """The application as the backend's own client sees it when it verifies."""
    if request.url.path == "/login":
        return httpx.Response(200, text="sign in", headers={"Set-Cookie": "visitor=guest; Path=/"})
    if request.headers.get("authorization") == "Bearer tok-1":
        return httpx.Response(200, json={"email": "alice@example.test"})
    return httpx.Response(401, json={"error": "sign in"})
