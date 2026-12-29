"""The whole path with the real runner and Chromium; only Docker is replaced.

Run with FKX_BROWSER_PYTHON pointing at a Python that has playwright installed.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from engines.api_testing.egress import EgressPolicy
from engines.api_testing.http import build_client
from engines.api_testing.identities import Exchange, Identity, IdentitySession, parse_recipe
from engines.api_testing.verify_login import VerifyContext, verify
from tests.browser.kit import ENV, Broker

PYTHON = os.environ.get("FKX_BROWSER_PYTHON", "")
RUNNER = Path(__file__).resolve().parents[3] / "apps/browser-runner"
pytestmark = pytest.mark.skipif(not PYTHON, reason="FKX_BROWSER_PYTHON is not set: no playwright here")
sys.path.insert(0, str(RUNNER / "tests"))


class _Loopback(httpx.AsyncBaseTransport):
    """The fixture listens on 127.0.0.1; the policy is given a private address it may allow."""

    def __init__(self) -> None:
        self.inner = httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        request.url = request.url.copy_with(host="127.0.0.1")
        return await self.inner.handle_async_request(request)


def real_runner(job_dir: Path) -> None:
    job = json.loads((job_dir / "job.json").read_text())
    for pin in job["pins"]:
        pin["ip"] = "127.0.0.1"
    (job_dir / "job.json").write_text(json.dumps(job))
    subprocess.run([PYTHON, "-m", "fkx_browser", str(job_dir)], cwd=RUNNER / "src", check=True, timeout=120)


@pytest.fixture
def app():
    from login_app import LoginApp, serve

    with serve(LoginApp()) as running:
        yield running


def scan(app, monkeypatch, tmp_path, page: str, **recipe):
    from login_app import PASSWORD, USER

    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "browser_login")
    monkeypatch.setattr(ENV, lambda: Broker(tmp_path, real_runner))
    base = f"http://app.test:{app.port}"
    saved = parse_recipe({"kind": "browser_login", "login_url": f"{base}/{page}", "username": USER,
                          "password": PASSWORD, "check_url": f"{base}/api/me", **recipe})  # fmt: skip

    async def go():
        policy = EgressPolicy(scan_id="e2e", allowed_hosts={"app.test"}, allow_private=True, rate_per_s=100,
                              burst=100, resolver=lambda _h, _p: ["10.1.2.3"])  # fmt: skip
        async with build_client(policy, inner=_Loopback()) as client:
            session = IdentitySession(Identity("primary", recipe=saved), client)
            record = await verify(session, VerifyContext(base, []))
            answer = (
                await session.send(Exchange("GET", f"{base}/api/me")) if record.state == "verified" else None
            )
            return record, answer

    return asyncio.run(go())


def test_a_script_built_login_gives_a_verified_session_the_proofs_can_use(app, monkeypatch, tmp_path):
    record, answer = scan(app, monkeypatch, tmp_path, "login")
    assert record.state == "verified", record.reason
    assert answer.status_code == 200 and answer.json()["id"] == "u1"
    assert len(app.logins) == 1


def test_a_two_factor_login_gives_a_verified_session(app, monkeypatch, tmp_path):
    from login_app import TOTP_SECRET

    record, answer = scan(app, monkeypatch, tmp_path, "totp-login", totp_secret=TOTP_SECRET)
    assert record.state == "verified", record.reason
    assert answer.status_code == 200


def test_a_captcha_fails_the_login_and_says_why(app, monkeypatch, tmp_path):
    record, _ = scan(app, monkeypatch, tmp_path, "captcha")
    assert record.state == "failed" and "CAPTCHA" in record.reason


def test_a_real_crawl_feeds_routes_to_the_scan_and_writes_nothing(monkeypatch, tmp_path):
    from spa_app import SpaApp, serve

    from engines.api_testing.browser.crawl import crawl_job, run_crawl
    from services.observed_routes import as_routes

    with serve(SpaApp()) as spa:
        base = f"http://app.test:{spa.port}"
        policy = EgressPolicy(scan_id="s1", allowed_hosts={"app.test"}, allow_private=True, rate_per_s=100, burst=100,
                              resolver=lambda _h, _p: ["10.1.2.3"])  # fmt: skip
        job = crawl_job(
            f"{base}/", {"primary": {"bearer_token": "t1"}}, policy, click=True, max_pages=30, seeds=[]
        )
        broker = Broker(tmp_path, real_runner)
        broker.profile = "browser-scan"
        requests, done, rejected, timed_out = asyncio.run(run_crawl(broker, job, policy))
        assert spa.writes() == []
    assert done is not None and done.failure is None and rejected == 0 and not timed_out
    templates = {r["template"] for r in as_routes(requests, lambda path: path)}
    assert {"/api/products", "/api/profile"} <= templates
    assert not {t for t in templates if "logout" in t or "reset" in t}


class _DomSink(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(
            b"<!doctype html><body><div id=o></div><script>document.getElementById('o').innerHTML = "
            b"new URLSearchParams(location.search).get('q') || '';</script></body>"
        )


def test_a_real_script_proof_confirms_a_dom_sink(monkeypatch, tmp_path):
    from engines.api_testing.browser import client_xss
    from engines.api_testing.browser.events import Address

    server = ThreadingHTTPServer(("127.0.0.1", 0), _DomSink)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://app.test:{server.server_address[1]}"
        policy = EgressPolicy(scan_id="s1", allowed_hosts={"app.test"}, allow_private=True, rate_per_s=100, burst=100,
                              resolver=lambda _h, _p: ["10.1.2.3"])  # fmt: skip
        found = client_xss.candidates([Address(path="/dom", hash_path=None, params=["q"])])
        broker = Broker(tmp_path, real_runner)
        broker.profile = "browser-scan"
        observed, done = asyncio.run(
            client_xss.run_xss(broker, client_xss.xss_job(f"{base}/", found, policy), policy)
        )
        findings, _ = asyncio.run(client_xss.decide(found, observed))
    finally:
        server.shutdown()
        server.server_close()
    assert done is not None and done.failure is None
    assert [f["proof_outcome"] for f in findings] == ["confirmed"]
