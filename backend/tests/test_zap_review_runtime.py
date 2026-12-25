"""Stopping survives a second cancel, and scope matches the addresses as ZAP writes them."""

from __future__ import annotations

import asyncio
import re

import pytest

from scanners.zap import AuthConfig, JwtAuthConfig, ZapScanConfig
from scanners.zap.automation import build_automation_plan
from scanners.zap.session_check import probe_addresses
from scanners.zap_dast_scanner import _coerce_auth
from tests.zap_support import Broker, config, scanner


class _SlowStop(Broker):
    async def stop(self, profile, job_dir):
        await asyncio.sleep(0.2)
        await super().stop(profile, job_dir)


@pytest.mark.asyncio
async def test_a_cancel_while_the_stop_is_in_flight_does_not_abort_it(monkeypatch, tmp_path):
    broker = _SlowStop(tmp_path, hang=True)
    zap = scanner(monkeypatch, broker)
    running = asyncio.create_task(zap.scan_with_config(config(auth=_coerce_auth(None))))
    await asyncio.wait_for(broker.started.wait(), 5)
    zap.request_stop()
    await asyncio.sleep(0.05)
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(running, 5)
    assert len(broker.stopped) == 1


def _plan(target: str) -> dict:
    auth = AuthConfig(jwt=JwtAuthConfig(token="secret"))
    return build_automation_plan(ZapScanConfig(target_url=target, scan_type="full", auth=auth))


@pytest.mark.parametrize(("target", "seen_by_zap"), [
    ("https://app.example.com/my app", "https://app.example.com/my%20app/x"),
    ("https://app.example.com/my%20app", "https://app.example.com/my%20app/x"),
    ("https://app.example.com/café", "https://app.example.com/caf%C3%A9/x"),
    ("https://bücher.example", "https://xn--bcher-kva.example/x"),
    ("https://straße.example:8443/a", "https://xn--strae-oqa.example:8443/a/x"),
])  # fmt: skip
def test_scope_matches_the_encoded_address(target, seen_by_zap):
    plan = _plan(target)
    context = plan["env"]["contexts"][0]
    assert any(re.fullmatch(p, seen_by_zap) for p in context["includePaths"])
    assert not any(re.fullmatch(p, seen_by_zap) for p in context["excludePaths"])
    assert context["urls"][0].isascii() and " " not in context["urls"][0]
    rules = next(j for j in plan["jobs"] if j["type"] == "replacer")["rules"]
    assert re.fullmatch(rules[0]["url"], seen_by_zap)
    assert probe_addresses(ZapScanConfig(target_url=target))


def test_a_host_that_cannot_be_encoded_is_refused_with_a_reason(monkeypatch, tmp_path):
    broker = Broker(tmp_path)
    zap = scanner(monkeypatch, broker)
    asyncio.run(zap.scan_target("https://a‍b..é/"))
    assert zap.last_status.startswith("failed:") and not broker.started.is_set()
