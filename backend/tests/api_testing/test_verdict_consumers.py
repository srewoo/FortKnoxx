"""The other paths that decide a read: probe re-confirmation and fix retests."""

from __future__ import annotations

import asyncio

import httpx

from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from engines.api_testing.proof import run_proof
from engines.api_testing.proofs_read import cross_user_read_proof
from tests.api_testing.board_app import ITEM, LIST, A, B, Board, client_for, run


def _read(app, rid="1"):
    async def go():
        async with client_for(app) as client:
            return await run_proof(
                cross_user_read_proof(
                    f"https://app.test/api/posts/{rid}",
                    owner=IdentitySession(identity_from_auth_config("primary", A), client),
                    attacker=IdentitySession(identity_from_auth_config("secondary", B), client),
                    anon=IdentitySession(Identity("anonymous", role="anonymous"), client),
                    owner_id="1",
                    attacker_id="2",
                    template="/api/posts/{id}",
                )
            )

    return asyncio.run(go())


def test_should_not_prove_a_read_of_a_record_the_reader_is_also_listed():
    assert _read(Board(shared=True)).outcome == "likely"


def test_should_prove_a_read_of_a_record_only_its_owner_is_listed():
    assert _read(Board(leaks=True)).outcome == "confirmed"


def test_should_not_call_a_200_that_nothing_can_read_a_refusal():
    """A retest must not close a finding on a response that says nothing about whose data it is."""
    assert _read(Board(redacts=True)).outcome == "inconclusive"
    assert _read(Board()).outcome == "not_vulnerable"


def test_should_count_the_tests_that_had_no_working_starting_request():
    """The live scan reports "nothing was tested" when this equals the number of tests run."""

    class Refuses(Board):
        def _item(self, request, user, rid):
            return httpx.Response(500)

    summary = run(Refuses(), [LIST, ITEM], is_production=True)["summary"]
    assert summary["tests_run"] > 0 and summary["tests_skipped"] == summary["tests_run"]
