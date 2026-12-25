"""A scanner broker that answers as told, and a target for the login check: the two outside boundaries."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from scanners import zap_dast_scanner
from scanners.zap import ZapScanConfig
from services.scanner_broker import BrokerRunResult, ScannerBrokerClient


def report(instances: int = 0, name: str = "Cross Site Scripting") -> str:
    found = [
        {"uri": f"http://app.test/p{i}", "method": "GET", "param": "q", "attack": "'"}
        for i in range(instances)
    ]
    alerts = [{"pluginid": "40012", "name": name, "riskcode": "3", "instances": found}] if found else []
    return json.dumps({"site": [{"@name": "http://app.test", "alerts": alerts}]})


class Broker(ScannerBrokerClient):
    def __init__(
        self, root: Path, *, returncode: int = 0, body: str | None = None, stdout: str = "", hang=False
    ):
        super().__init__("http://broker", "t", root)
        self.returncode, self.body, self.stdout = returncode, report() if body is None else body, stdout
        self.hang = hang
        self.plan = ""
        self.stopped: list[str] = []
        self.started = asyncio.Event()
        self._killed = asyncio.Event()

    async def available(self) -> bool:
        return True

    async def run(self, profile, job_dir, args, *, timeout_s):
        self.plan = (job_dir / "plan.yaml").read_text()
        self.started.set()
        if self.hang:
            await self._killed.wait()
            return BrokerRunResult(137, False, "", "")
        if self.body != "<none>":
            (job_dir / "zap-report.json").write_text(self.body)
        return BrokerRunResult(self.returncode, False, self.stdout, "")

    async def stop(self, profile, job_dir):
        self.stopped.append(job_dir.name)
        self._killed.set()


def scanner(monkeypatch, broker: Broker, target=None) -> zap_dast_scanner.ZAPDastScanner:
    """``target``: the handler answering the login check; none means nothing may be sent."""

    async def not_spa(_url):
        return False

    def refuse(request):
        raise AssertionError(f"unexpected request to {request.url}")

    monkeypatch.setattr(zap_dast_scanner, "broker_from_env", lambda: broker)
    monkeypatch.setattr(zap_dast_scanner, "_looks_like_spa", not_spa)
    monkeypatch.setattr(
        "scanners.zap.session_check.probe_client",
        lambda target_url: httpx.AsyncClient(transport=httpx.MockTransport(target or refuse)),
    )
    return zap_dast_scanner.ZAPDastScanner()


def config(**kw) -> ZapScanConfig:
    kw.setdefault("openapi", zap_dast_scanner.OpenApiConfig(auto_discover=False))
    return ZapScanConfig(target_url="http://app.test", **kw)
