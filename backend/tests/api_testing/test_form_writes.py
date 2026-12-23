"""FK-BL015 / FK-BL016: changing or deleting another user's record through an HTML form."""

from __future__ import annotations

import copy
from urllib.parse import parse_qsl

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.policy.match import finding_kind
from tests.api_testing.fake_form_app import ROUTES, FormApp

IDS = ("FK-BL015", "FK-BL016")


@pytest.fixture(autouse=True)
def _opted_in(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_EXPERIMENTAL", "form_write_checks")


async def _run(app: FormApp, *, production: bool = False):
    config = AccessRunConfig(
        base_url="http://app.test",
        routes=ROUTES,
        seed_canaries=False,
        is_production=production,
        primary_auth={"bearer_token": "token-a", "user_id": "2"},
        secondary_auth={"bearer_token": "token-b", "user_id": "3"},
    )
    async with httpx.AsyncClient(transport=app.transport()) as client:
        result = await run_access_tests(config, client)
    return [f for f in result["findings"] if f["test_id"] in IDS], result


@pytest.mark.asyncio
async def test_should_confirm_edits_and_deletes_when_the_app_never_checks_the_owner():
    found, _ = await _run(FormApp())
    assert {(f["test_id"], f["file_path"], f["proof_outcome"]) for f in found} == {
        ("FK-BL015", "/profile/{userId}", "confirmed"),
        ("FK-BL015", "/notes/{id}/edit", "confirmed"),
        ("FK-BL016", "/notes/{id}/delete", "confirmed"),
    }
    assert all(f["cwe"] == "CWE-639" and f["method"] == "POST" for f in found)


@pytest.mark.asyncio
async def test_should_leave_the_data_as_it_was():
    app = FormApp()
    before = copy.deepcopy((app.bios, app.notes))
    found, result = await _run(app)
    assert (app.bios, app.notes) == before
    assert result["summary"]["test_data_left_at"] == []
    assert all("The scan undid its changes." in f["description"] for f in found)


@pytest.mark.asyncio
async def test_should_attack_with_the_attackers_own_token_and_never_touch_the_login_name():
    app = FormApp()
    await _run(app)
    assert all(data["_csrf"] == f"csrf-{who}" for who, _, data in app.posts)
    assert {data["username"] for _, _, data in app.posts if "username" in data} == {"u2", "u3"}


@pytest.mark.asyncio
async def test_should_only_delete_records_the_scan_created():
    app = FormApp()
    await _run(app)
    deleted = {path for _, path, _ in app.posts if path.endswith("/delete")}
    assert deleted and not deleted & {"/notes/17/delete", "/notes/18/delete"}


@pytest.mark.asyncio
@pytest.mark.parametrize("behaviour", ["checks_owner", "shared", "ignores_id"])
async def test_should_not_report_an_app_that(behaviour):
    app = FormApp(**{behaviour: True})
    before = copy.deepcopy((app.bios, app.notes))
    found, _ = await _run(app)
    # ignores_id only makes the profile safe: the notes stay open to everyone.
    assert not [f for f in found if behaviour != "ignores_id" or f["file_path"].startswith("/profile")]
    assert (app.bios, app.notes) == before


@pytest.mark.asyncio
async def test_should_say_so_when_a_change_cannot_be_undone():
    app = FormApp(frozen_after=3)  # the attacker's own edit and both attacks work, then nothing does
    found, result = await _run(app)
    profile = next(f for f in found if f["file_path"] == "/profile/{userId}")
    assert "could not undo everything" in profile["description"]
    assert result["summary"]["test_data_left_at"] == ["/profile/{userId}"]


@pytest.mark.asyncio
async def test_should_submit_nothing_on_production():
    app = FormApp()
    found, _ = await _run(app, production=True)
    assert not found and not app.posts


@pytest.mark.asyncio
async def test_should_hide_csrf_tokens_in_the_reproduction():
    found, _ = await _run(FormApp())
    for finding in found:
        command = finding["evidence_bundle"]["reproduce"]
        assert "_csrf=$CSRF_TOKEN" in command and "csrf-3" not in command


@pytest.mark.asyncio
async def test_should_report_a_rails_style_patch_form_by_its_overridden_method():
    users = {"token-a": "2", "token-b": "3"}
    bios = {"2": "likes tea", "3": "likes coffee"}

    def handle(request: httpx.Request) -> httpx.Response:
        who = users.get(request.headers.get("Authorization", "").removeprefix("Bearer "))
        if who is None:
            return httpx.Response(302, headers={"Location": "/login"})
        asked = request.url.path.rsplit("/", 1)[1]
        if request.method == "GET":
            if asked != who:
                return httpx.Response(404)
            # POST form with a Rails method override; the server acts on it as PATCH.
            return httpx.Response(
                200,
                html=f'<form method="post" action="/profile/{who}"><input type="hidden" name="_method" value="patch">'
                f'<input type="hidden" name="_csrf" value="csrf-{who}"><textarea name="bio">{bios[who]}</textarea>'
                "<button>Save</button></form>",
            )
        data = dict(parse_qsl(request.content.decode()))
        if data.get("_csrf") != f"csrf-{who}" or data.get("_method") != "patch":
            return httpx.Response(403)
        bios[asked] = data["bio"]  # never checks that asked == who
        return httpx.Response(302, headers={"Location": "/"})

    config = AccessRunConfig(
        base_url="http://app.test",
        routes=[("GET", "/profile/{userId}"), ("PATCH", "/profile/{userId}")],
        seed_canaries=False,
        primary_auth={"bearer_token": "token-a", "user_id": "2"},
        secondary_auth={"bearer_token": "token-b", "user_id": "3"},
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        found = [f for f in (await run_access_tests(config, client))["findings"] if f["test_id"] in IDS]
    assert len(found) == 1
    assert (found[0]["method"], found[0]["file_path"], found[0]["proof_outcome"]) == (
        "PATCH",
        "/profile/{userId}",
        "confirmed",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("checks_owner", "expected"), [(False, [("DELETE", "/notes/{id}", "confirmed")]), (True, [])]
)
async def test_should_test_delete_links_that_a_script_submits(checks_owner, expected):
    app = FormApp(delete_links=True, checks_owner=checks_owner)
    before = copy.deepcopy(app.notes)
    config = AccessRunConfig(
        base_url="http://app.test", routes=[("GET", "/notes"), ("POST", "/notes"), ("DELETE", "/notes/{id}")],
        seed_canaries=False, primary_auth={"bearer_token": "token-a", "user_id": "2"},
        secondary_auth={"bearer_token": "token-b", "user_id": "3"},
    )  # fmt: skip
    async with httpx.AsyncClient(transport=app.transport()) as client:
        found = [
            f for f in (await run_access_tests(config, client))["findings"] if f["test_id"] == "FK-BL016"
        ]
    assert [(f["method"], f["file_path"], f["proof_outcome"]) for f in found] == expected
    assert app.notes == before


@pytest.mark.asyncio
@pytest.mark.parametrize("behaviour", [{}, {"ignores_id": True}, {"checks_owner": True}])
async def test_should_leave_every_field_of_both_users_as_it_was(behaviour):
    app = FormApp(**behaviour)
    _, result = await _run(app)
    assert app.cities == {"2": "Oslo", "3": "Pune"} and app.bios == {"2": "likes tea", "3": "likes coffee"}
    assert result["summary"]["test_data_left_at"] == []


@pytest.mark.asyncio
async def test_should_not_call_it_proven_when_the_application_offers_the_form_to_the_other_user():
    found, _ = await _run(FormApp(open_edit=True))
    edit = next(f for f in found if f["file_path"] == "/notes/{id}/edit")
    assert edit["proof_outcome"] == "likely" and edit["triage_tier"] == "needs_review"
    profile = next(f for f in found if f["file_path"] == "/profile/{userId}")
    assert profile["proof_outcome"] == "confirmed"  # that page is refused to the other user, the write is not


@pytest.mark.asyncio
async def test_should_submit_nothing_unless_the_operator_opted_in(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL")
    app = FormApp()
    found, _ = await _run(app)
    assert not found and not app.posts


def test_should_join_form_findings_with_the_intended_policy():
    assert {finding_kind(i) for i in IDS} == {"object"}
