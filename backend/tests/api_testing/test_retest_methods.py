"""A finding that covers PUT and PATCH is fixed only when both are."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from services.retest import retest_findings
from tests.api_testing.crud_app import CrudApp, routes
from tests.api_testing.test_retest import cipher, get, seed_db, store  # noqa: F401 — fixture re-used
from tests.api_testing.write_path_support import confirmed, run_suite


@pytest.mark.parametrize(
    ("still_open", "expected"),
    [
        (("bola_patch",), "still_vulnerable"),
        (("bola_put",), "still_vulnerable"),
        ((), "fixed"),
    ],
    ids=["patch-open", "put-open", "both-fixed"],
)
def test_should_retest_every_method_of_a_merged_finding(cipher, still_open, expected):  # noqa: F811
    both = ("PUT", "PATCH")
    app = CrudApp("bola_put", "bola_patch", updates=both)
    finding = confirmed(asyncio.run(run_suite(app, routes(*both))), "FK-BL005")[0]
    assert finding["methods"] == ["PUT", "PATCH"]

    async def stored():
        db = await seed_db(cipher)
        for doc, name in zip(db.api_identities.docs, ("primary", "secondary"), strict=True):
            doc["name"] = name
        store(db, finding, "f1")
        return db

    db = asyncio.run(stored())
    fixed = CrudApp(*still_open, updates=both)
    factory = lambda _repo: httpx.AsyncClient(transport=httpx.MockTransport(fixed))  # noqa: E731
    (result,) = asyncio.run(retest_findings(db, "repo-1", ["f1"], client_factory=factory, cipher=cipher))
    assert result["outcome"] == expected, result
    assert get(db, "f1")["triage_status"] == ("resolved" if expected == "fixed" else "open")
