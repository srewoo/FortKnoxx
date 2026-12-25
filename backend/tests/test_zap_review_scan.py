"""What a live scan keeps of its ZAP run, and that a bad ZAP setting costs only the ZAP stage."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from services.coverage_ledger import build_coverage_ledger
from services.dast_orchestrator import run_dast_scan
from tests.test_dast_orchestrator import _MemCol
from tests.zap_support import Broker, scanner


def _attacked(places: int) -> str:
    found = [{"uri": "http://app.test/search?q=1", "method": "GET", "param": f"p{i}", "attack": "'"}
             for i in range(places)]  # fmt: skip
    alert = {"pluginid": "40018", "name": "SQL Injection", "riskcode": "3", "instances": found}
    return json.dumps({"site": [{"@name": "http://app.test", "alerts": [alert]}]})


async def _live_scan(monkeypatch, tmp_path, *, profile: str = "safe", **broker):
    monkeypatch.setattr(
        "services.target_guard.socket.getaddrinfo",
        lambda h, p, *a, **k: [(2, 1, 6, "", ("93.184.216.34", p))],
    )
    db = SimpleNamespace(
        scans=_MemCol(), vulnerabilities=_MemCol(), webhooks=_MemCol(), repositories=_MemCol()
    )
    db.scans.docs.append({"id": "s1", "repo_id": "r", "status": "queued"})
    stand_in = Broker(tmp_path, **broker)
    zap = scanner(monkeypatch, stand_in)
    answer = httpx.MockTransport(lambda request: httpx.Response(200, text="ok"))
    async with httpx.AsyncClient(transport=answer) as client:
        await run_dast_scan(
            db, scan_id="s1", repo_id="r", target_url="http://app.test", profile=profile,
            zap_scanner=zap, http_client=client,
        )  # fmt: skip
    return db, stand_in


def _zap_entry(db) -> dict:
    ledger = db.scans.docs[0]["coverage_ledger"]
    runs = ledger["scanners_executed"] + ledger["scanners_failed_or_skipped"]
    return next(run for run in runs if run["name"] == "ZAP")


def _other_findings(db) -> list[dict]:
    return [f for f in db.vulnerabilities.docs if f.get("detected_by") != "zap_dast"]


@pytest.mark.asyncio
async def test_the_stored_scan_keeps_auth_state_and_the_cap_note(monkeypatch, tmp_path):
    db, _ = await _live_scan(monkeypatch, tmp_path, body=_attacked(9))
    entry = _zap_entry(db)
    assert entry["auth_state"] == "unauthenticated"
    assert any("FORTKNOXX_ZAP_MAX_INSTANCES" in w for w in entry["warnings"])
    first = next(f for f in db.vulnerabilities.docs if f.get("occurrences"))
    assert first["occurrences"] == 9
    assert all(any(f"p{i}" in place for place in first["affected_urls"]) for i in range(9))


@pytest.mark.asyncio
async def test_a_partial_zap_run_keeps_its_reason(monkeypatch, tmp_path):
    db, _ = await _live_scan(monkeypatch, tmp_path, returncode=1, stdout="x")
    assert "exit code 1" in _zap_entry(db)["reason"]
    assert db.scans.docs[0]["status"] == "partial"


def test_what_the_ledger_copies_is_bounded():
    run = {"name": "ZAP", "status": "partial", "reason": "r" * 5000, "warnings": ["w" * 5000] * 200,
           "auth_state": "a" * 500}  # fmt: skip
    ledger = build_coverage_ledger(scan_id="s", repo_id="r", tier="safe", scanner_runs=[run], findings=[])
    entry = ledger["scanners_failed_or_skipped"][0]
    assert len(entry["reason"]) <= 500 and len(entry["warnings"]) <= 50
    assert (
        max(map(len, entry["warnings"])) <= 500 and "auth_state" not in entry
    ), "not one of the three states"


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["FORTKNOXX_ZAP_MAX_INSTANCES", "FORTKNOXX_ZAP_TIMEOUT_SECONDS"])
async def test_a_bad_zap_setting_fails_the_zap_stage_only(monkeypatch, tmp_path, name):
    monkeypatch.setenv(name, "abc")
    db, broker = await _live_scan(monkeypatch, tmp_path)
    assert db.scans.docs[0]["status"] == "partial" and _other_findings(db)
    assert _zap_entry(db)["status"] == "failed" and not broker.started.is_set()


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["full", "comprehensive"])
async def test_an_old_queued_profile_fails_the_zap_stage_only(monkeypatch, tmp_path, profile):
    db, broker = await asyncio.wait_for(_live_scan(monkeypatch, tmp_path, profile=profile), 30)
    assert db.scans.docs[0]["status"] == "partial" and _other_findings(db)
    entry = _zap_entry(db)
    assert entry["status"] == "failed" and "profile" in entry["error"]
    assert not broker.started.is_set()
