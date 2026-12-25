"""What a cross-user read may be called: confirmed, needs review, inconclusive or refused."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from engines.api_testing.proof import ProofTest, Run, Verdict, run_proof
from services.access_matrix import build_cells
from tests.api_testing.board_app import CRUD, ITEM, LIST, Board, cell, confirmed, run

READS = {"FK-BL001", "FK-BL012"}
ENDPOINT = "GET /api/posts/{id}"


def _proof(verdict: Verdict) -> ProofTest:
    async def fine() -> Run:
        return Run(verdict=Verdict(False, "read_back"))

    async def attack() -> Run:
        return Run(verdict=verdict)

    return ProofTest("FK-BL001", "t", "CWE-639", "high", "/x", fine, fine, attack)


def test_should_call_a_test_nothing_could_decide_inconclusive_and_report_no_finding():
    result = asyncio.run(run_proof(_proof(Verdict(False, "read_back", undecided="no way to tell"))))
    assert (result.outcome, result.reason) == ("inconclusive", "no way to tell")
    assert result.to_finding() is None


def test_should_never_draw_a_denied_cell_over_an_inconclusive_one():
    seen = [
        {"endpoint": "GET /a", "role": "other_user", "outcome": o} for o in ("not_vulnerable", "inconclusive")
    ]
    assert build_cells(seen) == {}
    assert build_cells([*seen, {**seen[0], "outcome": "confirmed"}]) == {"GET /a": {"other_user": "allowed"}}


@pytest.mark.parametrize("production", [True, False])
def test_should_confirm_a_read_with_no_owner_field_and_a_changing_response(production):
    app = Board(leaks=True, owner_key=None, timestamps=True)
    result = run(app, [LIST, ITEM], is_production=production)
    assert "FK-BL001" in confirmed(result)
    assert cell(result, ENDPOINT) == "allowed"


def test_should_record_a_refused_read_as_denied():
    result = run(Board(owner_key=None, timestamps=True), [LIST, ITEM], is_production=True)
    assert not confirmed(result)
    assert cell(result, ENDPOINT) == "denied"


def test_should_list_a_read_nothing_can_decide_as_inconclusive_with_its_reason():
    result = run(Board(owner_key=None, redacts=True), [LIST, ITEM], is_production=True)
    assert not confirmed(result)
    assert cell(result, ENDPOINT) is None
    listed = [e for e in result["summary"]["inconclusive"] if e["target"] == "/api/posts/{id}"]
    assert listed and all(e["reason"] and e["test_id"] == "FK-BL001" for e in listed)


def test_should_confirm_when_the_owner_id_cannot_be_tied_to_a_test_user():
    """Cookie sessions, no id hint: the records name an owner the scan has never heard of."""

    class Unknown(Board):
        def _view(self, record):
            return {**record, "owner_id": "u-" + str(int(self.owners[record["id"]]) * 1000)}

    app = Unknown(leaks=True, owner_key=None)
    opaque = {"primary_auth": {"bearer_token": "tA"}, "secondary_auth": {"bearer_token": "tB"}}
    result = run(app, [LIST, ITEM], is_production=True, **opaque)
    assert "FK-BL001" in confirmed(result)


@pytest.mark.parametrize("production", [True, False])
def test_should_not_confirm_content_the_application_lists_to_everyone(production):
    result = run(Board(shared=True), CRUD, is_production=production)
    assert not confirmed(result) & READS


def test_should_still_confirm_the_same_read_when_the_records_are_private():
    result = run(Board(leaks=True), CRUD)
    assert "FK-BL001" in confirmed(result)
    assert "FK-BL012" in confirmed(result)


def test_should_only_ask_for_review_when_nothing_establishes_that_a_record_is_private():
    """No listing at all: the planted value proves the read, not that the record was not for everyone."""
    routes = [ITEM, ("POST", "/api/posts"), ("DELETE", "/api/posts/{id}")]
    result = run(Board(leaks=True), routes)
    assert not confirmed(result) & READS
    review = [f for f in result["findings"] if f["test_id"] == "FK-BL001"]
    assert review and review[0]["triage_tier"] == "needs_review"
    assert "private" in review[0]["proof_reason"]


def test_should_take_the_applications_own_private_mark_as_proof_of_privacy():
    class Marked(Board):
        def _view(self, record):
            return {**record, "visibility": "private"}

    routes = [ITEM, ("POST", "/api/posts"), ("DELETE", "/api/posts/{id}")]
    assert "FK-BL001" in confirmed(run(Marked(leaks=True), routes))


def _profiles(profile):
    """``/api/users/{id}``: any signed-in user may open any profile; no listing exists."""

    def handle(request: httpx.Request) -> httpx.Response:
        who = {"Bearer tA": "1", "Bearer tB": "2"}.get(request.headers.get("Authorization", ""))
        if who is None:
            return httpx.Response(401, json={"error": "sign in"})
        asked = request.url.path.rsplit("/", 1)[1]
        return httpx.Response(200, json={"id": asked, **profile(asked)})

    return handle


@pytest.mark.parametrize(
    ("profile", "outcome"),
    [
        (lambda uid: {"name": f"user {uid}", "bio": "hello " * int(uid)}, "likely"),
        (lambda uid: {"name": f"user {uid}", "email": f"u{uid}@x.test"}, "confirmed"),
    ],
)
def test_should_only_confirm_a_user_keyed_read_of_data_that_is_not_a_public_profile(profile, outcome):
    result = run(_profiles(profile), [("GET", "/api/users/{id}")], is_production=True)
    assert {f["proof_outcome"] for f in result["findings"] if f["test_id"] == "FK-BL002"} == {outcome}


def test_should_not_confirm_a_record_a_public_feed_shows_to_everyone():
    class Feed(Board):
        def __call__(self, request):
            if request.url.path == "/api/feed":
                return httpx.Response(200, json={"posts": list(self.records.values())})
            return super().__call__(request)

    result = run(Feed(shared=False, leaks=True), [*CRUD, ("GET", "/api/feed")])
    assert not confirmed(result) & READS
