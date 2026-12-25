"""Unit 7: finished scans become Jira issues, once, and Jira never decides anything."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from services.notify.config import ConfigError, create, update
from services.notify.jira import sync
from services.release_gate import evaluate_gate
from tests.notify.fakes.jira import FakeJira
from tests.notify.jira_support import World, dep, jira
from tests.notify.support import needs_mongo, real_db

pytestmark = [pytest.mark.asyncio, needs_mongo]


@pytest.fixture(autouse=True)
def feature_on(monkeypatch, lasting_key):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "notifications")


@pytest.fixture
def fake() -> FakeJira:
    return FakeJira()


async def test_rescans_with_moved_lines_make_one_issue_per_flaw(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        for offset in range(0, 50, 5):
            await world.scan([{"n": 1, "line_start": 1 + offset}, {"n": 2, "line_start": 2 + offset}])
        assert len(fake.issues) == 2 and world.comments() == []
        (link, _) = await world.links()
        assert (
            link["state"] == "open" and link["url"] == f"https://x.atlassian.net/browse/{link['issue_key']}"
        )
        fields = next(iter(fake.issues.values()))["fields"]
        assert "fortknoxx" in fields["labels"] and "name-r1" in fields["summary"]
        assert "Query built from input" in json.dumps(fields["description"])


async def test_nothing_proving_a_finding_reaches_jira(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": 1, "evidence": "PROOF-DATA", "code_snippet": "SNIPPET-DATA"}])
        await world.scan(
            [{"n": 2, "description": "LIVE-DATA", "url": "https://app.example.com/a?token=Q"}],
            scan_type="dast",
        )
        sent = json.dumps([r["body"] for r in fake.requests])
        assert len(fake.issues) == 2
        for secret in ("PROOF-DATA", "SNIPPET-DATA", "LIVE-DATA", "token=Q"):
            assert secret not in sent


async def test_an_answer_lost_after_create_is_adopted_not_repeated(fake):
    fake.lose_create_response = True
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": 1}])
        (row,) = await world.rows()
        assert row["state"] == "pending" and (await world.links())[0]["state"] == "creating"
        await world.drain(later=1)  # too soon: Cloud search may not show the issue yet
        assert len(fake.calls("GET", "search")) == 1
        await raw.ticket_links.update_many({}, {"$set": {"creating_at": 0}})
        await world.drain(later=1)
        (link,) = await world.links()
        assert len(fake.issues) == 1 and link["state"] == "open" and link["issue_key"] == "SEC-1"


async def test_a_refused_create_leaves_no_half_made_link(fake):
    fake.fail.append(("POST", "issue", 400, {}))
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": 1}])
        assert await world.links() == [] and (await world.rows())[0]["state"] == "dead"


async def test_another_accounts_issue_with_our_label_is_not_adopted(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        fake.fail.append(("POST", "issue", 503, {}))
        await world.scan([{"n": 1}])
        jql = fake.calls("GET", "search")[0]["query"]["jql"]
        label = jql.split('labels = "')[1].rstrip('"')
        fake.add_issue("SEC", ["fortknoxx", label], creator={"accountId": "someone-else"})
        await raw.ticket_links.update_many({}, {"$set": {"creating_at": 0}})
        await world.drain(later=1)
        (link,) = await world.links()
        assert len(fake.issues) == 2 and link["issue_key"] == "SEC-2"


async def test_the_same_code_in_two_repositories_is_two_issues(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup("r1")
        await world.setup("r2")
        same = {"n": 1, "fingerprint": "same"}
        await world.scan([same], repo_id="r1")
        await world.scan([same], repo_id="r2")
        assert len(fake.issues) == 2


async def test_over_the_cap_the_highest_severity_goes_first_and_the_rest_are_recorded(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup(max_new_per_scan=2)
        await world.scan([{"n": 1}, {"n": 2, "severity": "critical"}, {"n": 3}, {"n": 4}])
        assert len(fake.issues) == 2
        assert any("critical" in i["fields"]["summary"] for i in fake.issues.values())
        skipped = [r for r in await world.rows() if r["state"] == "skipped"]
        assert [r["skipped_reason"] for r in skipped] == ["over_cap", "over_cap"]


async def test_a_finding_dismissed_before_sending_gets_no_issue(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await raw.vulnerabilities.create_index("id")
        world.drain, send = _nothing, world.drain
        await world.scan([{"n": 1}])
        await raw.vulnerabilities.update_many({}, {"$set": {"triage_status": "false_positive"}})
        await send()
        (row,) = await world.rows()
        assert fake.issues == {} and row["state"] == "skipped" and row["skipped_reason"] == "dismissed"


async def _nothing(later: float = 0) -> None:
    return None


async def test_a_package_is_one_issue_and_more_advisories_are_a_comment(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup(group_by="package")
        await world.scan([dep(1), dep(2)], scanner_runs=[{"name": "semgrep", "status": "completed"}])
        assert len(fake.issues) == 1
        await world.scan([dep(1), dep(2), dep(3, "critical")])
        assert len(fake.issues) == 1
        (link,) = await world.links()
        assert len(link["members"]) == 3 and link["severity"] == "critical"
        assert "CVE-2026-0003" in " ".join(world.comments())


async def test_not_reported_is_said_once_and_only_after_a_scan_that_could_tell(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": 1}])
        await world.scan([], status="partial")
        await world.scan([], scan_type="pull_request")
        await world.scan([], execution="runner")
        await world.scan([], scan_type="dast")
        await world.scan([], scanner_runs=[{"name": "semgrep", "status": "failed"}])
        await world.scan([], suppressed_count=1001)
        assert world.comments() == []
        gone = await world.scan([])
        await world.scan([])
        (comment,) = world.comments()
        assert f"Not reported by scan {gone}" in comment and "fixed" in comment
        assert len(fake.issues) == 1


async def test_still_detected_while_done_is_said_once_and_done_opens_nothing(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        made = await world.setup()
        await world.scan([{"n": 1}])
        findings = await raw.vulnerabilities.find({}, {"_id": 0}).to_list(None)

        def gate(found):
            return json.dumps(
                evaluate_gate({"status": "completed"}, found, now=datetime(2027, 1, 1, tzinfo=UTC))
            )

        before = gate(findings)
        fake.set_done()
        await sync.run(raw, outbound=world.out)
        (link,) = await world.links()
        assert link["status_category"] == "done" and link["status_name"] == "Done"
        assert link["resolution"] == "Won't Do" and link["synced_at"]
        after = await raw.vulnerabilities.find({}, {"_id": 0}).to_list(None)
        assert after == findings and gate(after) == before
        await world.scan([{"n": 1}])
        await world.scan([{"n": 1}])
        (comment,) = world.comments()
        assert "still detects" in comment
        assert (await raw.notify_destinations.find_one({"id": made.id}))["next_sync_at"] > 0


async def test_an_unlinked_or_deleted_issue_is_not_recreated(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": 1}])
        fake.issues.clear()
        await sync.run(raw, outbound=world.out)
        assert (await world.links())[0]["state"] == "missing"
        await raw.notify_seen.delete_many({})  # even if it looked new again
        await world.scan([{"n": 1}])
        assert fake.issues == {}
        await raw.ticket_links.update_many({}, {"$set": {"state": "unlinked"}})
        await raw.notify_seen.delete_many({})
        await world.scan([{"n": 1}])
        assert fake.issues == {}


async def test_a_failed_sync_keeps_the_old_status_and_says_so(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        await world.setup()
        await world.scan([{"n": 1}])
        fake.set_done()
        fake.fail.append(("GET", "search", 503, {}))
        await sync.run(raw, outbound=world.out)
        (link,) = await world.links()
        assert link["sync_error"] == "http_503" and link["status_category"] is None
        fake.token = "rotated"
        await raw.notify_destinations.update_many({}, {"$set": {"next_sync_at": 0}})
        await sync.run(raw, outbound=world.out)
        assert (await raw.notify_destinations.find_one({}))["state"] == "broken"


async def test_a_jira_that_cannot_take_issues_is_refused_at_save(fake):
    fake.projects.clear()
    async with real_db() as raw:
        world = World(raw, fake)
        with pytest.raises(ConfigError, match="SEC"):
            await world.setup()
        assert await raw.notify_destinations.count_documents({}) == 0
        fake.token = "another"
        with pytest.raises(ConfigError, match="http_401"):
            await create(world.db, jira(), outbound=world.out)


async def test_switching_off_needs_no_jira(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        made = await world.setup()
        fake.token = "another"
        off = jira().model_copy(update={"enabled": False, "secret": None})
        assert not (await update(world.db, made.id, off, outbound=world.out)).enabled


async def test_jira_takes_new_findings_only(fake):
    async with real_db() as raw:
        world = World(raw, fake)
        data = jira()
        data.rules[0].events.append("gate.failed")
        with pytest.raises(ConfigError, match="new"):
            await create(world.db, data, outbound=world.out)
