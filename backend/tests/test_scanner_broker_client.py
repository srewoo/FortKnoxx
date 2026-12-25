"""Backend side of the scanner broker: the client, and ZAP's use of it."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from scanners import zap_dast_scanner
from scanners.zap import ZapScanConfig
from services.scanner_broker import BrokerError, ScannerBrokerClient, broker_from_env


def _client(tmp_path: Path, handler) -> ScannerBrokerClient:
    return ScannerBrokerClient("http://broker:8090", "tok", tmp_path, transport=httpx.MockTransport(handler))


def test_broker_from_env_requires_a_token():
    assert broker_from_env({}) is None
    with pytest.raises(BrokerError, match="TOKEN"):
        broker_from_env({"FORTKNOXX_SCANNER_BROKER_URL": "http://b:8090"})
    c = broker_from_env({"FORTKNOXX_SCANNER_BROKER_URL": "http://b:8090/", "FORTKNOXX_SCANNER_BROKER_TOKEN": "t",
                         "FORTKNOXX_SCAN_WORK_DIR": "/w"})
    assert c.base_url == "http://b:8090" and c.scan_work_dir == Path("/w")


def test_job_dirs_must_sit_directly_under_the_root(tmp_path):
    c = _client(tmp_path, lambda r: httpx.Response(200))
    job = c.new_job_dir("zap")
    assert job.parent == tmp_path and c.job_id_for(job) == job.name
    nested = job / "deeper"
    nested.mkdir()
    with pytest.raises(BrokerError):
        c.job_id_for(nested)


def test_run_sends_profile_job_and_bearer(tmp_path):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers["authorization"]
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"returncode": 0, "timed_out": False, "stdout_tail": "", "stderr_tail": ""})

    c = _client(tmp_path, handler)
    job = c.new_job_dir("zap")
    result = asyncio.run(c.run("zap", job, ["zap.sh"], timeout_s=60))
    assert result.returncode == 0
    assert seen["auth"] == "Bearer tok"
    assert seen["body"] == {"profile": "zap", "job_id": job.name, "args": ["zap.sh"], "timeout_s": 60}


def test_refusal_raises(tmp_path):
    c = _client(tmp_path, lambda r: httpx.Response(403, json={"detail": "not pinned"}))
    with pytest.raises(BrokerError, match="403"):
        asyncio.run(c.run("zap", c.new_job_dir("zap"), ["zap.sh"], timeout_s=5))


def test_zap_runs_through_the_broker_and_cleans_up(tmp_path, monkeypatch):
    report = {"site": [{"alerts": [{"pluginid": "40012", "alert": "XSS", "riskcode": "3", "instances": [
        {"uri": "http://t/a", "method": "GET", "param": "q"}]}]}]}

    class FakeBroker(ScannerBrokerClient):
        calls: list = []

        async def available(self):
            return True

        async def run(self, profile, job_dir, args, *, timeout_s):
            assert (job_dir / "plan.yaml").is_file(), "plan is written before the broker is asked"
            (job_dir / "zap-report.json").write_text(json.dumps(report))
            self.calls.append((profile, job_dir, args))
            from services.scanner_broker import BrokerRunResult
            return BrokerRunResult(0, False, "", "")

    broker = FakeBroker("http://b", "t", tmp_path)
    monkeypatch.setattr(zap_dast_scanner, "broker_from_env", lambda: broker)

    async def no_docker():
        raise AssertionError("local docker must not be probed in broker mode")

    async def not_spa(_url):
        return False

    monkeypatch.setattr(zap_dast_scanner, "_docker_available", no_docker)
    monkeypatch.setattr(zap_dast_scanner, "_looks_like_spa", not_spa)

    findings = asyncio.run(zap_dast_scanner.ZAPDastScanner().scan_with_config(
        ZapScanConfig(target_url="http://t", scan_type="baseline")
    ))
    profile, job_dir, args = broker.calls[0]
    assert profile == "zap" and args == list(zap_dast_scanner.ZAP_ARGS)
    assert findings, "report parsed"
    assert not job_dir.exists(), "job directory removed after the scan"


def test_zap_skips_cleanly_when_broker_is_down(tmp_path, monkeypatch):
    class DownBroker(ScannerBrokerClient):
        async def available(self):
            return False

    monkeypatch.setattr(zap_dast_scanner, "broker_from_env", lambda: DownBroker("http://b", "t", tmp_path))
    out = asyncio.run(zap_dast_scanner.ZAPDastScanner().scan_with_config(ZapScanConfig(target_url="http://t")))
    assert out == []


def test_local_sandbox_matches_the_broker_profile():
    argv = zap_dast_scanner.local_sandbox_argv("fkx-zap-x", Path("/w"), "img")
    for flag in ("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--user=1000:1000"):
        assert flag in argv
    assert not any("docker.sock" in a for a in argv)


def test_should_say_skipped_not_completed_when_zap_cannot_run(monkeypatch, tmp_path):
    from engines.api_testing.scan_support import run_status

    class DownBroker(ScannerBrokerClient):
        async def available(self) -> bool:
            return False

    monkeypatch.setattr(zap_dast_scanner, "broker_from_env", lambda: DownBroker("http://b", "t", tmp_path))
    zap = zap_dast_scanner.ZAPDastScanner()
    assert asyncio.run(zap.scan_with_config(ZapScanConfig(target_url="http://app.test"))) == []
    why = "the scanner broker is not reachable"
    assert run_status(zap) == {"status": "not_run", "error": why, "reason": why}
    assert run_status(object()) == {"status": "completed"}




@pytest.mark.parametrize(("result", "expected"), [
    ((0, True), {"status": "failed", "error": "timed out after 5s"}),
    ((137, False), {"status": "failed", "error": "ZAP exited with code 137"}),
    ((0, False), {"status": "failed", "error": "ZAP wrote no report"}),
])  # fmt: skip
def test_should_say_failed_when_zap_ran_but_produced_nothing(monkeypatch, tmp_path, result, expected):
    from engines.api_testing.scan_support import run_status
    from services.scanner_broker import BrokerRunResult

    class Broker(ScannerBrokerClient):
        async def available(self) -> bool:
            return True

        async def run(self, profile, job_dir, args, *, timeout_s):
            return BrokerRunResult(result[0], result[1], "", "")

    async def not_spa(_url):
        return False

    monkeypatch.setattr(zap_dast_scanner, "broker_from_env", lambda: Broker("http://b", "t", tmp_path))
    monkeypatch.setattr(zap_dast_scanner, "_looks_like_spa", not_spa)
    zap = zap_dast_scanner.ZAPDastScanner()
    out = asyncio.run(zap.scan_with_config(ZapScanConfig(target_url="http://t", scan_type="baseline", timeout_seconds=5)))
    assert out == [] and run_status(zap) == {**expected, "reason": expected["error"]}
