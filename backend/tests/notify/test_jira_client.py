"""Unit 7: the Jira client of both flavours, through the real outbound guard."""

from __future__ import annotations

import httpx
import pytest

from services.notify.jira import client_for
from services.notify.jira.check import problems
from services.notify.jira.client import JiraError
from services.notify.models import JiraRule
from tests.notify.fakes.jira import FakeJira
from tests.notify.support import outbound

pytestmark = pytest.mark.asyncio

FLAVOURS = ["cloud", "datacenter"]


def config(flavour: str) -> dict:
    base = "https://x.atlassian.net" if flavour == "cloud" else "https://jira.example.com/jira"
    return {"flavour": flavour, "api_base": base, "browse_url": base,
            "email": "bot@example.com" if flavour == "cloud" else None}  # fmt: skip


def _client(fake: FakeJira, secret: str = "made-up-token"):
    return client_for(config(fake.flavour), secret, outbound(inner=httpx.ASGITransport(fake)))


def _fields(client, blocks) -> dict:
    return {"project": {"key": "SEC"}, "issuetype": {"name": "Task"}, "summary": "s",
            "description": client.rich(blocks), "labels": ["fortknoxx", "fkx-1"]}  # fmt: skip


@pytest.mark.parametrize("flavour", FLAVOURS)
async def test_create_find_and_comment(flavour):
    fake = FakeJira(flavour)
    client = _client(fake)
    me = await client.myself()
    issue_id, key = await client.create(_fields(client, [(False, "Reported."), (True, "title\n\nplace")]))
    assert key == "SEC-1"
    (hit,) = await client.search('project = "SEC" AND labels = "fkx-1"', "creator,status")
    assert hit["id"] == issue_id and client.user_id(hit["fields"]["creator"]) == me
    await client.comment(issue_id, [(False, "Not reported by scan s2.")])
    assert len(fake.issues[issue_id]["comments"]) == 1


@pytest.mark.parametrize("flavour", FLAVOURS)
async def test_search_reads_every_page(flavour):
    fake = FakeJira(flavour)
    fake.page_size = 2
    ids = [fake.add_issue("SEC", ["fortknoxx"]) for _ in range(5)]
    hits = await _client(fake).search(f"id in ({', '.join(ids)})", "status")
    assert len(hits) == 5


async def test_wiki_markup_in_finding_text_cannot_leave_noformat():
    client = _client(FakeJira("datacenter"))
    text = client.rich([(True, "{nofo{noformat}rmat} [~admin] !http://evil.example.com/x.png!")])
    assert text.startswith("{noformat}\n") and text.endswith("\n{noformat}")
    inside = text.removeprefix("{noformat}").removesuffix("{noformat}")
    assert "{" not in inside and "}" not in inside


async def test_cloud_text_is_plain_adf_text_nodes():
    doc = _client(FakeJira()).rich([(True, "[~admin] <@x> *bold*\n\nhttp://evil.example.com")])
    nodes = [n for p in doc["content"] for n in p["content"]]
    assert {n["type"] for n in nodes} == {"text"} and all("marks" not in n and n["text"] for n in nodes)


@pytest.mark.parametrize(
    ("status", "outcome"), [(401, "broken"), (403, "broken"), (400, "dead"), (429, "retry"), (503, "retry")]
)
async def test_failures_are_classified_without_their_text(status, outcome):
    fake = FakeJira()
    fake.fail.append(("GET", "myself", status, {"Retry-After": "30"}))
    with pytest.raises(JiraError) as caught:
        await _client(fake).myself()
    assert caught.value.result.outcome == outcome and "planned" not in str(caught.value)
    if status == 429:
        assert caught.value.result.retry_after_s == 30


async def test_an_answer_that_is_not_what_jira_sends_is_not_believed():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 201, "headers": []})
        await send({"type": "http.response.body", "body": b'{"id": "../../admin", "key": "x"}'})

    client = client_for(config("cloud"), "t", outbound(inner=httpx.ASGITransport(app)))
    with pytest.raises(JiraError) as caught:
        await client.create({})
    assert caught.value.result.code == "bad_response"
    with pytest.raises(JiraError):
        await client.comment("../../admin", [(False, "x")])  # never put into a URL


@pytest.mark.parametrize("flavour", FLAVOURS)
async def test_check_lists_what_would_stop_an_issue(flavour):
    fake = FakeJira(flavour)
    fake.page_size = 2
    client = _client(fake)
    assert await problems(client, [JiraRule(project_key="SEC")]) == []
    team = {"fieldId": "customfield_1", "name": "Team", "required": True, "hasDefaultValue": False}
    fake.projects["OPS"] = FakeJira.project(extra=[team])
    fake.projects["OLD"] = FakeJira.project(labels=False)
    found = await problems(client, [JiraRule(project_key="OPS"), JiraRule(project_key="NOPE"),
                                    JiraRule(project_key="SEC", issue_type="Epic"),
                                    JiraRule(project_key="OLD")])  # fmt: skip
    text = " | ".join(found)
    assert "Team (customfield_1)" in text and "NOPE" in text and "'Epic'" in text and "Labels" in text
    filled = JiraRule(project_key="OPS", extra_fields={"customfield_1": "x"})
    assert await problems(client, [filled]) == []


async def test_a_refused_token_is_a_failure_not_a_problem_list():
    with pytest.raises(JiraError) as caught:
        await problems(_client(FakeJira(), "wrong"), [JiraRule(project_key="SEC")])
    assert caught.value.result.outcome == "broken"
