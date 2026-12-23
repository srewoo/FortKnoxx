"""FK-BL015 / FK-BL016: changing or deleting another user's record through an HTML form."""

from __future__ import annotations

import copy

import httpx
import pytest

from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.policy.match import finding_kind
from tests.api_testing.fake_form_app import ROUTES, FormApp

IDS = ("FK-BL015", "FK-BL016")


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
    assert result["summary"]["form_data_left_at"] == []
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
    assert result["summary"]["form_data_left_at"] == ["/profile/{userId}"]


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


def test_should_join_form_findings_with_the_intended_policy():
    assert {finding_kind(i) for i in IDS} == {"object"}
