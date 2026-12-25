"""Unit 6: finished scans become messages, once, however the process dies."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from services.notify import periodic, reconcile
from tests.notify.support import add, needs_mongo, real_db, repo, scoped, webhook

pytestmark = [pytest.mark.asyncio, needs_mongo]

ALL = ["gate.failed", "finding.new_high", "scan.incomplete", "risk.expiring"]
PLANTED = "AKIA" + "Q7WJ2MZ4XK9PTRVB"  # made up, split so scanners of this repository ignore it


@pytest.fixture(autouse=True)
def feature_on(monkeypatch, lasting_key):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")


def _later(seconds: int = 1) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()


async def _setup(raw, tenant: str = "default", repo_id: str = "r1"):
    await repo(raw, repo_id, tenant)
    await raw.repositories.update_one({"id": repo_id}, {"$set": {"branch": "main"}})
    return await add(scoped(raw, tenant), webhook(rules=[{"events": ALL}]))


def _finding(scan_id: str, n: int = 1, **extra):
    base = {"id": f"{scan_id}-f{n}", "scan_id": scan_id, "repo_id": "r1", "tenant_id": "default",
            "severity": "high", "title": f"SQL injection {n}", "file_path": "app/db.py", "line_start": n,
            "cwe": "CWE-89", "code_snippet": f"run(q + name_{n})", "fingerprint": f"{scan_id}-{n}",
            "detected_by": "Semgrep"}  # fmt: skip
    return {**base, **extra}


async def _scan(raw, scan_id: str, findings=(), *, seconds: int = 1, **extra):
    doc = {"id": scan_id, "repo_id": "r1", "tenant_id": "default", "status": "completed",
           "completed_at": _later(seconds), "suppressed_findings": [], "suppressed_count": 0,
           "scanner_runs": [{"name": "semgrep", "status": "completed"}], "job": {"kind": "repository"}}  # fmt: skip
    if findings:
        await raw.vulnerabilities.insert_many([_finding(scan_id, **f) for f in findings])
    await raw.scans.insert_one({**doc, **extra})


async def _sent(raw, event: str | None = None) -> list[dict]:
    rows = await raw.notify_deliveries.find({}, {"_id": 0}).to_list(None)
    return [r for r in rows if event is None or event in r["events"]]


async def test_a_finding_is_new_once_even_when_it_moves():
    async with real_db() as raw:
        await _setup(raw)
        await _scan(raw, "s1", [{"n": 1}])
        await reconcile.run(raw)
        (first,) = await _sent(raw, "finding.new_high")
        assert first["payload"]["findings"][0]["title"] == "SQL injection 1"
        assert first["payload"]["counts"]["high"] == 1

        await _scan(raw, "s2", [{"n": 1, "line_start": 80}, {"n": 2}], seconds=2)
        await reconcile.run(raw)
        second = [r for r in await _sent(raw, "finding.new_high") if r["scan_id"] == "s2"]
        assert [f["title"] for f in second[0]["payload"]["findings"]] == ["SQL injection 2"]
        assert await raw.scans.count_documents({"notified_at": {"$exists": False}}) == 0


@pytest.mark.parametrize("step", ["_record", "_mark_gone", "_done"])
async def test_a_crash_between_any_two_writes_loses_and_repeats_nothing(step, monkeypatch):
    async with real_db() as raw:
        await _setup(raw)
        await _scan(raw, "s1", [{"n": 1}])
        real = getattr(reconcile, step)

        async def die(*args, **kwargs):
            monkeypatch.setattr(reconcile, step, real)
            raise RuntimeError("process killed")

        monkeypatch.setattr(reconcile, step, die)
        if step == "_done":
            with pytest.raises(RuntimeError):
                await reconcile.run(raw)
        else:
            await reconcile.run(raw)
        await reconcile.run(raw)
        assert len(await _sent(raw, "finding.new_high")) == 1
        assert await raw.scans.count_documents({"notified_at": {"$exists": True}}) == 1
        assert await raw.notify_seen.count_documents({}) == 2  # fingerprint and code


async def test_a_partial_scan_says_what_did_not_run_and_marks_nothing_gone():
    async with real_db() as raw:
        await _setup(raw)
        await _scan(raw, "s1", [{"n": 1}])
        runs = [{"name": "semgrep", "status": "failed"}, {"name": "trivy", "status": "completed"}]
        await _scan(raw, "s2", seconds=2, status="partial", scanner_runs=runs)
        await reconcile.run(raw)
        (note,) = (r for r in await _sent(raw, "scan.incomplete") if r["scan_id"] == "s2")
        assert note["payload"]["counts"]["not_run_scanners"] == ["semgrep"]
        assert await raw.notify_seen.count_documents({"gone_at": {"$ne": None}}) == 0

        await _scan(raw, "s3", seconds=3)
        await reconcile.run(raw)
        assert await raw.notify_seen.count_documents({"gone_at": {"$ne": None}}) == 2


async def test_a_cancelled_scan_sends_nothing():
    async with real_db() as raw:
        await _setup(raw)
        await _scan(raw, "s1", [{"n": 1}], status="cancelled")
        await reconcile.run(raw)
        assert await _sent(raw) == [] and await raw.scans.count_documents({"notified_at": None}) == 0


async def test_held_and_dismissed_findings_are_not_listed():
    async with real_db() as raw:
        await _setup(raw)
        await _scan(raw, "s1", [{"n": 1, "triage_tier": "needs_review"}, {"n": 2, "triage_status": "false_positive"},
                                {"n": 3, "severity": "medium"}])  # fmt: skip
        await reconcile.run(raw)
        assert await _sent(raw, "finding.new_high") == []
        # A held one that is confirmed later is still news.
        await _scan(raw, "s2", [{"n": 1}], seconds=2)
        await reconcile.run(raw)
        assert len(await _sent(raw, "finding.new_high")) == 1


@pytest.mark.parametrize(
    "extra", [{"job": {"kind": "repository", "branch": "feature/x"}}, {"scan_type": "pull_request"}]
)
async def test_other_branches_and_pull_requests_record_nothing(extra):
    async with real_db() as raw:
        await _setup(raw)
        await _scan(raw, "s1", [{"n": 1}], **extra)
        await reconcile.run(raw)
        assert await _sent(raw) == [] and await raw.notify_seen.count_documents({}) == 0


async def test_live_findings_are_reported_and_their_proof_stays_home():
    async with real_db() as raw:
        await _setup(raw)
        live = {"n": 1, "url": "https://app.example.com/users/7?token=" + PLANTED, "method": "GET",
                "description": "read victim order 991", "code_snippet": "password = " + PLANTED,
                "evidence_bundle": {"response": "victim@example.com"}}  # fmt: skip
        await _scan(raw, "s1", [live], scan_type="dast")
        await reconcile.run(raw)
        everything = json.dumps([r["payload"] for r in await _sent(raw)])
        assert await _sent(raw, "finding.new_high")
        for secret in (PLANTED, "victim", "991", "password ="):
            assert secret not in everything


async def test_only_scans_finished_after_a_destination_was_switched_on():
    async with real_db() as raw:
        await _setup(raw)
        await _scan(raw, "old", [{"n": 1}], seconds=-3600)
        await reconcile.run(raw)
        assert await _sent(raw) == []
        # A backlog scan that finished before the second destination existed is not its business.
        await _scan(raw, "s1", [{"n": 2}])
        late = await add(scoped(raw), webhook(name="late", rules=[{"events": ALL}]))
        await raw.notify_destinations.update_one({"id": late.id}, {"$set": {"enabled_at": _later(3600)}})
        await reconcile.run(raw)
        assert await _sent(raw) and late.id not in {r["destination_id"] for r in await _sent(raw)}


async def test_without_a_destination_or_with_the_feature_off_no_scan_is_touched(monkeypatch):
    async with real_db() as raw:
        await repo(raw)
        await _scan(raw, "s1", [{"n": 1}])
        await reconcile.run(raw)
        await add(scoped(raw), webhook(rules=[{"events": ALL}]))
        monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "")
        await _scan(raw, "s2", seconds=5)
        await reconcile.run(raw)
        assert await raw.scans.count_documents({"notified_at": {"$exists": True}}) == 0


async def test_a_scan_that_cannot_be_processed_is_given_up_and_says_so(monkeypatch):
    async with real_db() as raw:
        await _setup(raw)
        await _scan(raw, "bad", [{"n": 1}])
        await _scan(raw, "next", [{"n": 2}], seconds=2)

        async def broken(*args, **kwargs):
            raise RuntimeError("no")

        monkeypatch.setattr(reconcile, "digest", broken)
        for _ in range(reconcile.MAX_ATTEMPTS - 1):
            await reconcile.run(raw)
        stored = await raw.scans.find_one({"id": "bad"})
        assert "notified_at" not in stored
        assert "notify_attempts" not in await raw.scans.find_one({"id": "next"})  # waits its turn
        await reconcile.run(raw)
        stored = await raw.scans.find_one({"id": "bad"})
        assert stored["notified_at"] and stored["notify_error"] == "could_not_process"


async def test_each_tenant_hears_only_its_own_scans():
    async with real_db() as raw:
        await _setup(raw)
        other = await _setup(raw, "other", "r9")
        await _scan(raw, "s1", [{"n": 1}])
        await reconcile.run(raw)
        assert other.id not in {r["destination_id"] for r in await _sent(raw)}


async def test_an_expiring_acceptance_is_told_once():
    async with real_db() as raw:
        await _setup(raw)

        def accepted(n, days):
            return {
                "n": n,
                "triage_status": "accepted_risk",
                "risk_acceptance": {"expires_at": _later(days * 86400)},
            }

        await _scan(raw, "s1", [accepted(1, 3), accepted(2, 30), accepted(3, -1)], seconds=-60)
        await periodic.expiring_risks(raw)
        (note,) = await _sent(raw, "risk.expiring")
        assert [f["title"] for f in note["payload"]["findings"]] == ["SQL injection 1"]
        await periodic.expiring_risks(raw)
        await periodic.expiring_risks(raw, now=datetime.now(UTC) + timedelta(days=1))
        assert len(await _sent(raw, "risk.expiring")) == 1


async def test_the_dispatcher_runs_both_jobs():
    from services.notify.dispatcher import periodic_jobs

    assert {job.name for job in periodic_jobs()} >= {"reconcile", "risk-expiry"}


async def test_a_finished_scan_reaches_the_receiver_signed():
    import httpx

    from services.notify.senders import build_senders
    from services.notify.worker import Worker
    from tests.notify.fakes.chat import SlackHook
    from tests.notify.support import outbound

    hook = SlackHook()  # any recording receiver
    hook.answer = (200, "", {})
    async with real_db() as raw:
        made = await _setup(raw)
        await _scan(raw, "s1", [{"n": 1}])
        await reconcile.run(raw)
        worker = Worker(raw, build_senders(outbound(inner=httpx.ASGITransport(hook))))
        while await worker.run_once():
            pass
        sent = {json.loads(r["body"])["event"] for r in hook.requests}
        assert sent == {"finding.new_high", "gate.failed"}
        assert all(r["headers"]["x-fortknoxx-signature-256"] for r in hook.requests)
        assert {r["state"] for r in await _sent(raw)} == {"delivered"}
        stored = await raw.notify_destinations.find_one({"id": made.id})
        assert stored["last_error"] is None and stored["last_success_at"]
