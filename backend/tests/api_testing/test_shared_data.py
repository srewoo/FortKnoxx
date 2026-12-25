"""FK-SDE004: one user's private details in a response everyone reads."""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing.access_report import merged as _merged
from engines.api_testing.access_runner import AccessRunConfig, run_access_tests
from engines.api_testing.checks.shared_data import exposed
from engines.api_testing.scan_access import _distinct

VEHICLES = {"a": "4bae9968-ec7f-4de3-a3a0-ba1b2ab5e5e5", "b": "8f3c2a10-1d2e-4f5a-9b8c-7d6e5f4a3b2c"}


def _app(*, email: bool, vehicle: bool, own_key: bool = False):
    """A feed of posts; each author may carry their e-mail and the id of their (private) vehicle."""

    def author(who: str) -> dict:
        out = {"nickname": who}
        if email:
            out["email"] = f"{who}@x.io"
        if vehicle:
            out["vehicleid"] = VEHICLES[who]
        return out

    def handle(request: httpx.Request) -> httpx.Response:
        who = request.headers.get("Authorization", "")[-1:]
        if not who:
            return httpx.Response(401, json={})
        if request.url.path == "/api/vehicles":
            return httpx.Response(200, json=[{"uuid": VEHICLES[who], "model": "x"}])
        if request.url.path == "/api/posts/recent":
            posts = [{"id": f"post-{w}", "title": "hi", "author": author(w)} for w in "ab"]
            if own_key:  # the feed lists the objects themselves: they are its entries, not references
                posts = [{"uuid": VEHICLES[w], "model": "x"} for w in "ab"]
            return httpx.Response(200, json={"posts": posts, "total": 2})
        return httpx.Response(404, json={})

    return httpx.MockTransport(handle)


async def _findings(transport) -> list[dict]:
    config = AccessRunConfig(
        base_url="http://app.test",
        routes=[("GET", "/api/vehicles"), ("GET", "/api/posts/recent")],
        primary_auth={"bearer_token": "a", "user_id": "a@x.io"},
        secondary_auth={"bearer_token": "b", "user_id": "b@x.io"},
        seed_canaries=False,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        found = (await run_access_tests(config, client))["findings"]
    return [f for f in found if f["test_id"] == "FK-SDE004"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("app", "outcome"),
    [
        (_app(email=True, vehicle=True), "confirmed"),
        (_app(email=True, vehicle=False), "likely"),  # a team may show addresses by design
        (_app(email=False, vehicle=True), "likely"),  # a feed may link to items that are public elsewhere
        (_app(email=False, vehicle=False), None),
        (_app(email=False, vehicle=True, own_key=True), None),
    ],
)
async def test_private_details_in_a_shared_feed(app, outcome):
    found = await _findings(app)
    assert (found[0]["proof_outcome"] if found else None) == outcome


@pytest.mark.asyncio
async def test_the_finding_says_what_was_sent_and_where():
    (finding,) = await _findings(_app(email=True, vehicle=True))
    assert finding["severity"] == "medium" and finding["file_path"] == "/api/posts/recent"
    assert "e-mail address" in finding["description"] and "only they can list" in finding["description"]
    assert "b@x.io" not in finding["description"]  # the address itself stays in the evidence


def test_short_ids_and_account_lists_are_left_alone():
    assert exposed('[{"ref": "7"}]', set(), {"7"})["private_id"] == ["$[0].ref"]  # the caller drops short ids
    accounts = '[{"id": 1, "email": "b@x.io"}]'  # an account list: FK-BL014 judges it
    assert exposed(accounts, {"b@x.io"}, set()) == {"email": [], "private_id": []}
    assert exposed("not json", {"b@x.io"}, set()) == {"email": [], "private_id": []}


def test_the_same_flaw_on_several_objects_is_one_finding():
    def finding(path: str, outcome: str = "confirmed") -> dict:
        return {"test_id": "FK-BL001", "file_path": path, "proof_outcome": outcome, "description": "Read."}

    merged = _merged(
        [
            finding("/v/{carId}/location"),
            finding("/v/{vehicleId}/location"),
            finding("/v/{carId}/location", "likely"),
        ]
    )
    assert [(f["proof_outcome"], f["occurrences"]) for f in merged] == [("confirmed", 2), ("likely", 1)]
    assert "Seen in 2 test cases" in merged[0]["description"] and "Seen in" not in merged[1]["description"]


def test_a_route_named_twice_is_tested_once():
    routes = [
        ("GET", "/v/{carId}/location"),
        ("GET", "/v/{vehicleId}/location/"),
        ("PUT", "/v/{carId}/location"),
    ]
    assert _distinct(routes) == [("GET", "/v/{carId}/location"), ("PUT", "/v/{carId}/location")]


def test_a_review_note_is_dropped_when_the_open_read_is_itself_proven():
    def finding(test_id: str, outcome: str) -> dict:
        return {"test_id": test_id, "file_path": "/orders/{id}", "proof_outcome": outcome, "description": "x"}

    merged = _merged([finding("FK-BL001", "informational"), finding("FK-BL011", "confirmed")])
    assert [f["test_id"] for f in merged] == ["FK-BL011"]
    assert len(_merged([finding("FK-BL001", "informational"), finding("FK-BL011", "likely")])) == 2


def test_a_write_note_survives_the_open_read_and_a_restore_warning_survives_a_merge():
    def finding(test_id: str, outcome: str, text: str = "x") -> dict:
        return {
            "test_id": test_id,
            "file_path": "/orders/{id}",
            "proof_outcome": outcome,
            "description": text,
        }

    kept = _merged([finding("FK-BL006", "informational"), finding("FK-BL011", "confirmed")])
    assert sorted(f["test_id"] for f in kept) == [
        "FK-BL006",
        "FK-BL011",
    ]  # only read notes are answered by it
    warning = " It could NOT be put back as it was: please check status at http://app.test/orders/2."
    (merged,) = _merged(
        [finding("FK-BL013", "confirmed", "Set."), finding("FK-BL013", "confirmed", "Set." + warning)]
    )
    assert warning in merged["description"] and merged["occurrences"] == 2


def test_an_address_and_an_id_in_unrelated_places_are_not_proof():
    from engines.api_testing.checks.shared_data import together

    apart = exposed('{"team": [{"email": "b@x.io"}], "log": [{"ref": "12345678"}]}', {"b@x.io"}, {"12345678"})
    assert apart["email"] and apart["private_id"] and not together(apart)
    same = exposed(
        '{"posts": [{"author": {"email": "b@x.io", "car": "12345678"}}]}', {"b@x.io"}, {"12345678"}
    )
    assert together(same)


def test_findings_name_the_method_that_proves_them():
    from engines.api_testing.proof import METHOD_OF, ProofResult, ProofTest

    async def phase():  # never run
        raise AssertionError

    def method(test_id: str, **extra) -> str | None:
        test = ProofTest(test_id, "t", "CWE-1", "high", "/x/{id}", phase, phase, phase, **extra)
        return ProofResult(test, "confirmed", "r", []).to_finding()["method"]

    assert (method("FK-BL005"), method("FK-BL006"), method("FK-BL001")) == ("PUT", "DELETE", "GET")
    assert method("FK-BL005", method="PATCH") == "PATCH" and method("FK-XX999") is None
    assert METHOD_OF["FK-MA002"] == "POST"
