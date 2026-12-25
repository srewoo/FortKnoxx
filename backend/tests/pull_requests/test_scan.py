"""A pull request from the queue to the stored result, on real Git repositories."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from api import deps
from services import scan_jobs, scan_queue
from services.pull_requests import scan as pr_scan
from services.pull_requests.enqueue import enqueue_pull_request
from services.scan_pipeline import collect, runner
from services.scan_pipeline.spec import ScannerSpec
from services.scan_verdict import verdict
from settings.models import ScannerSettings
from tests.api.memdb import MemDB

pytestmark = pytest.mark.asyncio


class _Settings:
    async def get_scanner_settings(self):
        return ScannerSettings()

    async def get_api_keys(self):
        return {}

    async def get_setting(self, *_):
        return None


async def _eval_scanner(ctx):
    """Reports every line with ``eval(`` in the checkout."""
    import pathlib

    found = []
    for path in sorted(pathlib.Path(ctx.repo_path).glob("*.py")):
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if "eval(" in line:
                found.append({"title": "Use of eval", "severity": "high", "category": "sast", "cwe": "CWE-95",
                              "file_path": str(path), "line_start": number, "line_end": number, "detected_by": "x",
                              "code_snippet": line})  # fmt: skip
    return found


@pytest.fixture
def repo(origin, monkeypatch):
    monkeypatch.setattr(collect, "ALL_SCANNERS", (ScannerSpec("semgrep", None, _eval_scanner),))
    monkeypatch.setattr(collect, "AGGREGATION", (("add_enhanced_security", ("semgrep",)),))
    monkeypatch.setattr(runner, "settings_manager", _Settings())
    monkeypatch.setattr(deps.state, "git_integration_service", SimpleNamespace())
    for name in ("DATAFLOW_VERIFY", "REACHABILITY", "TRIAGE"):
        monkeypatch.setenv(f"FORTKNOXX_{name}", "0")
    return {
        "id": "r",
        "tenant_id": "default",
        "url": origin.url,
        "branch": "main",
        "scan_status": "completed",
    }


async def _run(db, repo, **pull):
    scan_id, _ = await enqueue_pull_request(db, repo, base_ref="main", **pull)
    db.scans.docs[-1].update(tenant_id="default")
    db.scans.docs[-1]["job"]["required"] = ["semgrep"]
    claimed = await scan_queue.claim(db, "me:1")
    await scan_jobs.run_job(db, claimed)
    return await db.scans.find_one({"id": scan_id})


async def test_only_what_the_pull_request_adds_blocks_it(origin, repo):
    origin.commit(app_dot_py="eval(old)\n", other_dot_py="eval(untouched)\n")
    origin.git("checkout", "-q", "-b", "feature")
    head = origin.commit(app_dot_py="eval(old)\nx = 1\ny = 2\nz = 3\neval(new)\n")
    db = MemDB()
    await db.repositories.insert_one(repo)
    scan = await _run(db, repo, head_sha=head)
    assert (scan["status"], scan.get("error_message")) == ("completed", None)
    assert (scan["commit_sha"], scan["vulnerabilities_count"], scan["high_count"]) == (head, 1, 1)
    stored = {
        (f["file_path"], f["line_start"]): f["pull_request_role"] for f in db.pull_request_findings.docs
    }
    # Line 1 is next to the change; without an earlier scan nobody knows its age.
    assert stored == {("app.py", 5): "new", ("app.py", 1): "related"}
    gate = await verdict(db, scan)
    assert not gate["passed"] and gate["breaches"][0]["line_start"] == 5
    # The repository's own results stay as they were.
    assert not db.vulnerabilities.docs and not db.api_code_routes.docs
    assert db.repositories.docs[0]["scan_status"] == "completed"


async def test_an_untouched_old_finding_does_not_block(origin, repo):
    origin.commit(app_dot_py="eval(old)\n")
    origin.git("checkout", "-q", "-b", "feature")
    head = origin.commit(app_dot_py="eval(old)\nx = 1\n", readme_dot_md="hi\n")
    db = MemDB()
    await db.repositories.insert_one(repo)
    await db.scans.insert_one(
        {
            "id": "s0",
            "repo_id": "r",
            "tenant_id": "default",
            "status": "completed",
            "started_at": "1",
            "scan_type": None,
        }
    )
    old = {
        "scan_id": "s0",
        "tenant_id": "default",
        "fingerprint": "before",
        "file_path": "app.py",
        "cwe": "CWE-95",
    }
    await db.vulnerabilities.insert_one({**old, "code_snippet": "eval(old)"})
    scan = await _run(db, repo, head_sha=head)
    assert (await verdict(db, scan))["passed"] and not db.pull_request_findings.docs


async def test_a_crashing_scanner_does_not_pass(origin, repo, monkeypatch):
    async def crash(_ctx):
        raise RuntimeError("boom")

    monkeypatch.setattr(collect, "ALL_SCANNERS", (ScannerSpec("semgrep", None, crash),))
    origin.commit(a_dot_py="1\n")
    origin.git("checkout", "-q", "-b", "feature")
    db = MemDB()
    await db.repositories.insert_one(repo)
    scan = await _run(db, repo, head_sha=origin.commit(a_dot_py="2\n"))
    assert scan["status"] in ("partial", "failed") and not (await verdict(db, scan))["passed"]


async def test_a_missing_branch_ends_the_scan_with_a_reason(origin, repo):
    origin.commit(a="1")
    db = MemDB()
    await db.repositories.insert_one(repo)
    scan = await _run(db, repo, head_ref="gone")
    assert scan["status"] == "failed" and "'gone' does not exist" in scan["error_message"]
    assert db.repositories.docs[0]["scan_status"] == "completed"


async def test_a_new_commit_replaces_the_waiting_scan_and_the_same_one_is_not_repeated():
    db, repo = MemDB(), {"id": "r", "branch": "main"}
    first, second = "a" * 40, "b" * 40
    one, is_new = await enqueue_pull_request(db, repo, base_ref="main", head_sha=first, number=3)
    assert is_new
    assert await enqueue_pull_request(db, repo, base_ref="main", head_sha=first, number=3) == (one, False)
    two, _ = await enqueue_pull_request(db, repo, base_ref="main", head_sha=second, number=3)
    await enqueue_pull_request(db, repo, base_ref="main", head_sha=second, number=4)
    assert {s["id"]: s["status"] for s in db.scans.docs}[one] == "cancelled"
    assert (await scan_queue.claim(db, "me:1"))["id"] == two


async def test_known_findings_come_from_the_last_finished_repository_scan():
    db = MemDB()
    assert await pr_scan.known_findings(db, "r") is None
    await db.scans.insert_many([
        {"id": "old", "repo_id": "r", "status": "completed", "started_at": "1"},
        {"id": "last", "repo_id": "r", "status": "partial", "started_at": "2", "scan_type": None},
        {"id": "pr", "repo_id": "r", "status": "completed", "started_at": "3", "scan_type": "pull_request"},
        {"id": "running", "repo_id": "r", "status": "running", "started_at": "4"},
    ])  # fmt: skip
    await db.vulnerabilities.insert_many([{"scan_id": s, "fingerprint": s} for s in ("old", "last", "pr")])
    assert (await pr_scan.known_findings(db, "r")).fingerprints == {"last"}


async def test_what_a_pull_request_scan_leaves_out_is_recorded(origin, repo, monkeypatch):
    async def twice(ctx):
        return 2 * await _eval_scanner(ctx)

    monkeypatch.setattr(collect, "ALL_SCANNERS", (ScannerSpec("semgrep", None, twice),))
    origin.commit(app_dot_py="x = 1\n")
    origin.git("checkout", "-q", "-b", "feature")
    head = origin.commit(app_dot_py="x = 1\neval(new)\n")
    db = MemDB()
    await db.repositories.insert_one(repo)
    scan = await _run(db, repo, head_sha=head)
    assert scan["hidden_counts"] == {"deduplication": 1}
    assert [(r["scan_id"], r["stage"]) for r in db.hidden_findings.docs] == [(scan["id"], "deduplication")]


async def _never(_ctx):
    await asyncio.sleep(60)
    return []


def _one_scanner_hangs(monkeypatch) -> None:
    specs = (ScannerSpec("semgrep", None, _eval_scanner), ScannerSpec("gitleaks", None, _never))
    monkeypatch.setattr(collect, "ALL_SCANNERS", specs)
    monkeypatch.setattr(collect, "AGGREGATION", (("add_enhanced_security", ("semgrep", "gitleaks")),))
    monkeypatch.setenv("FORTKNOXX_SCANNER_CONCURRENCY", "4")


async def _queued_pull_request(origin, repo, **job):
    origin.commit(app_dot_py="x = 1\n", other_dot_py="eval(untouched)\n")
    origin.git("checkout", "-q", "-b", "feature")
    head = origin.commit(app_dot_py="x = 1\neval(new)\n")
    db = MemDB()
    await db.repositories.insert_one(repo)
    scan_id, _ = await enqueue_pull_request(db, repo, base_ref="main", head_sha=head)
    db.scans.docs[-1].update(tenant_id="default")
    db.scans.docs[-1]["job"].update(job)
    return db, scan_id, await scan_queue.claim(db, "me:1")


async def _scanner_done(db) -> None:
    for _ in range(6000):
        if await db.scan_checkpoints.find_one({"scanner": "semgrep", "kind": "done"}):
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the scanner never finished")


async def _assert_kept(db, scan_id, status: str) -> None:
    scan = await db.scans.find_one({"id": scan_id})
    assert scan["status"] == status and scan["security_score"] is None
    assert [(f["file_path"], f["pull_request_role"]) for f in db.pull_request_findings.docs] == [
        ("app.py", "new")
    ]
    assert (scan["vulnerabilities_count"], scan["high_count"], scan["related_count"]) == (1, 1, 0)
    assert not (await verdict(db, scan))["passed"]
    assert not db.vulnerabilities.docs and not db.scan_checkpoints.docs
    assert db.repositories.docs[0]["scan_status"] == "completed"


def _time_out_after_the_first_scanner(monkeypatch, db) -> None:
    """The real time limit, started once there is something to keep: clone time varies."""

    async def limited(work, timeout):
        running = asyncio.ensure_future(work)
        await _scanner_done(db)
        return await asyncio.wait_for(running, timeout=0.05)

    clock = SimpleNamespace(wait_for=limited, CancelledError=asyncio.CancelledError)
    monkeypatch.setattr(pr_scan, "asyncio", clock)


async def test_a_pull_request_scan_that_times_out_keeps_what_was_found(origin, repo, monkeypatch):
    _one_scanner_hangs(monkeypatch)
    db, scan_id, claimed = await _queued_pull_request(origin, repo)
    _time_out_after_the_first_scanner(monkeypatch, db)
    await scan_jobs.run_job(db, claimed)
    await _assert_kept(db, scan_id, "timed_out")


async def test_a_cancelled_pull_request_scan_keeps_what_was_found(origin, repo, monkeypatch):
    _one_scanner_hangs(monkeypatch)
    db, scan_id, claimed = await _queued_pull_request(origin, repo)
    job = asyncio.create_task(scan_jobs.run_job(db, claimed))
    await _scanner_done(db)
    await db.scans.update_one({"id": scan_id}, {"$set": {"status": "cancelled"}})
    job.cancel()
    await asyncio.gather(job, return_exceptions=True)
    await _assert_kept(db, scan_id, "cancelled")


async def test_a_pull_request_scan_that_lost_its_workers_is_finished_from_what_was_stored(
    origin, repo, monkeypatch
):
    _one_scanner_hangs(monkeypatch)
    monkeypatch.setattr(scan_queue, "MAX_ATTEMPTS", 1)
    db, scan_id, claimed = await _queued_pull_request(origin, repo)
    job = asyncio.create_task(scan_jobs.run_job(db, claimed))
    await _scanner_done(db)
    job.cancel()  # the worker dies
    await asyncio.gather(job, return_exceptions=True)
    await db.scans.update_one({"id": scan_id}, {"$set": {"lease.until": 0}})
    for scan in await scan_queue.requeue_abandoned(db, "me:2"):
        await scan_jobs.report_given_up(db, scan)
    await _assert_kept(db, scan_id, "failed")
