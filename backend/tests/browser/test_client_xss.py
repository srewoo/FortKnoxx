"""Deciding what the script proof saw, and running it as a stage."""

from __future__ import annotations

import json

import pytest

from engines.api_testing.browser import client_xss
from engines.api_testing.browser.events import Address
from services import live_discovery, live_policy
from services.live_context import LiveContext
from services.scanner_broker import BrokerRunResult, ScannerBrokerClient
from tests.api.memdb import MemDB
from tests.browser.kit import app_api, guarded

ENV = "services.live_discovery.broker_from_env"
CANDIDATE = client_xss.Candidate(id=0, path="/search", hash_path=None, param="q")
LOAD = {"loaded": True, "fired": True, "blocked": False, "url": "http://app.test/search?q=x"}
QUIET = {**LOAD, "fired": False}
SEEN = {"kind": "xss", "id": 0, "canary_loaded": True, "reflected": True, "variant": 0, "control": QUIET,
        "attacks": [LOAD, LOAD], "csp_blocked": False}  # fmt: skip


def test_parameters_become_candidates_once_and_by_route():
    addresses = [Address(path="/search", hash_path=None, params=["q", "page"]),
                 Address(path="/", hash_path="/find", params=["term"])]  # fmt: skip
    found = client_xss.candidates(addresses)
    assert [(c.path, c.hash_path, c.param) for c in found] == [
        ("/search", None, "q"), ("/search", None, "page"), ("/", "/find", "term")]  # fmt: skip


async def decide(**change):
    return await client_xss.decide([CANDIDATE], [client_xss.Observation.model_validate({**SEEN, **change})])


@pytest.mark.asyncio
async def test_script_that_ran_twice_with_a_silent_control_is_confirmed():
    findings, report = await decide()
    [finding] = findings
    assert finding["proof_outcome"] == "confirmed" and finding["severity"] == "high"
    assert finding["cwe"] == "CWE-79" and finding["owasp_category"].startswith("A03")
    assert finding["file_path"] == "/search" and "q" in finding["title"]
    assert report["confirmed"] == 1 and report["inconclusive"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [{"control": {**QUIET, "loaded": False}},
                                    {"attacks": [LOAD, {**QUIET, "loaded": False}]},
                                    {"canary_loaded": False, "reflected": False, "variant": None,
                                     "control": None, "attacks": []}])  # fmt: skip
async def test_a_load_that_failed_decides_nothing(change):
    findings, report = await decide(**change)
    assert findings == [] and report["inconclusive"] == 1


@pytest.mark.asyncio
async def test_a_control_that_fires_is_not_reported_as_a_flaw():
    findings, _ = await decide(control=LOAD)
    assert findings[0]["proof_outcome"] == "informational" and findings[0]["severity"] == "info"


@pytest.mark.asyncio
async def test_blocked_by_policy_is_for_review_and_silence_is_nothing():
    nothing = {"variant": None, "control": None, "attacks": []}
    findings, _ = await decide(**nothing, csp_blocked=True)
    assert (
        findings[0]["triage_tier"] == "needs_review"
        and "Content Security Policy" in findings[0]["description"]
    )
    assert (await decide(**nothing))[0] == []


class Broker(ScannerBrokerClient):
    def __init__(self, root, events):
        super().__init__("http://broker.invalid", "token", root)
        self.events, self.jobs = events, []

    async def run(self, profile, job_dir, args, *, timeout_s):
        self.jobs.append(json.loads((job_dir / "job.json").read_text()))
        (job_dir / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in self.events))
        return BrokerRunResult(0, False, "", "")


class Run:
    findings: list = []


DONE = {"kind": "done", "sandboxed": True, "failure": None, "stopped_by": None}


async def stage(monkeypatch, tmp_path, events, *, environment="staging"):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "browser_crawl,client_xss")
    broker = Broker(tmp_path, events)
    monkeypatch.setattr(ENV, lambda: broker)
    db = MemDB()
    await db.repositories.insert_one({"id": "r1", "target_environment": environment})
    async with guarded(app_api) as client:
        ctx = LiveContext(db=db, scan_id="s1", repo_id="r1", target_url="http://app.test/", http_client=client,
                          enable_client_xss=True)  # fmt: skip
        ctx.client_routes = [Address(path="/search", hash_path=None, params=["q"])]
        plan = live_discovery.plan_xss(ctx, Run())
        return (plan if isinstance(plan, str) else await plan()), broker


@pytest.mark.asyncio
async def test_the_stage_reports_findings(monkeypatch, tmp_path):
    outcome, broker = await stage(monkeypatch, tmp_path, [SEEN, DONE])
    assert outcome.status == "completed" and len(outcome.findings) == 1
    job = broker.jobs[0]
    assert job["mode"] == "xss" and job["candidates"][0]["param"] == "q" and job["binding"].startswith("fkx")


@pytest.mark.asyncio
async def test_candidates_not_tried_make_it_partial(monkeypatch, tmp_path):
    outcome, _ = await stage(monkeypatch, tmp_path, [])
    assert outcome.status == "failed"


@pytest.mark.asyncio
async def test_no_payload_is_sent_to_production(monkeypatch, tmp_path):
    outcome, broker = await stage(monkeypatch, tmp_path, [SEEN, DONE], environment="production")
    assert isinstance(outcome, str) or outcome.status == "not_run"
    assert broker.jobs == []


def test_the_proof_is_an_attack_step_that_needs_a_proven_target():
    assert live_policy.is_intrusive({"enable_client_xss": True})
