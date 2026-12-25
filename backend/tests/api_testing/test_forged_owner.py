"""FK-MA001 is proven only when the application itself says the record became the victim's."""

from __future__ import annotations

import httpx

from tests.api_testing.board_app import CRUD, ITEM, Board, confirmed, run


def _ma(result):
    return [f for f in result["findings"] if f["test_id"] == "FK-MA001"]


def test_should_not_confirm_a_field_that_was_only_stored_and_echoed():
    result = run(Board(echo=True), CRUD)
    assert not _ma(result)


def test_should_not_confirm_an_echo_even_when_the_owner_can_read_the_record():
    result = run(Board(echo=True, shared=True), CRUD)
    assert not _ma(result)


def test_should_confirm_when_the_forged_owner_decides_who_owns_the_record():
    result = run(Board(obeys_owner=True, owner_key="authorId"), CRUD)
    assert "FK-MA001" in confirmed(result)


def test_should_be_inconclusive_when_the_application_never_says_who_owns_a_record():
    result = run(Board(echo=True, owner_key=None, shared=True), CRUD)
    assert not _ma(result)
    assert any(e["test_id"] == "FK-MA001" for e in result["summary"]["inconclusive"])


def test_should_be_inconclusive_when_records_cannot_be_read_back():
    routes = [r for r in CRUD if r != ITEM]

    class NoItemRead(Board):
        def _item(self, request, user, rid):
            if request.method == "GET":
                return httpx.Response(405)
            return super()._item(request, user, rid)

    result = run(NoItemRead(obeys_owner=True), routes)
    assert "FK-MA001" not in confirmed(result)


def test_should_confirm_by_the_victims_own_list_when_records_carry_no_owner_field():
    class Hidden(Board):
        """Takes the owner from the client, and never says in a record who that is."""

        def _create(self, user, body):
            return httpx.Response(
                201, json=self.add(str(body.get("UserId") or user), {"text": body.get("text")})
            )

    result = run(Hidden(owner_key=None, admin_reads=False), CRUD)
    assert "FK-MA001" in confirmed(result)
