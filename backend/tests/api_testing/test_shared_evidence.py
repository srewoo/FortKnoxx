"""Only a row that may be this very object casts doubt on a read; a common value elsewhere does not."""

from __future__ import annotations

import httpx
import pytest

from tests.api_testing.board_app import CRUD, USERS, Board, confirmed, run

ROUTES = [*CRUD, ("GET", "/api/categories")]


class Referenced(Board):
    """Private posts behind a leaking item route, beside public reference rows with the same small ids."""

    def __init__(self, extra, rows, **kwargs):
        self.extra, self.rows = extra, rows
        super().__init__(leaks=True, **kwargs)

    def add(self, user, fields):
        return super().add(user, {**fields, **self.extra})

    def __call__(self, request):
        if request.url.path == "/api/categories" and request.headers.get("Authorization") in USERS:
            return httpx.Response(200, json=self.rows)
        return super().__call__(request)


def both(row):
    return [row("1"), row("2")]


@pytest.mark.parametrize("seeded", [False, True], ids=["found", "planted"])
@pytest.mark.parametrize(
    ("extra", "rows", "same_id_row"),
    [
        ({"status": "in_progress"}, both(lambda i: {"id": i, "label": "in_progress"}), True),
        ({"category": "electronics"}, both(lambda i: {"id": i, "name": "electronics"}), True),
        ({"category": "electronics"}, both(lambda i: {"id": i, "category": "electronics"}), True),
        (
            {"category": "electronics"},
            both(lambda i: {"id": "c" + i, "product": {"id": i, "kind": "electronics"}}),
            False,
        ),
        ({"date": "2026-12-01"}, both(lambda i: {"id": i, "day": "2026-12-01"}), True),
        ({"category": "home and garden"}, both(lambda i: {"id": i, "name": "home and garden"}), True),
    ],
    ids=["status", "enum", "same-key", "nested", "date", "wordy-category"],
)
def test_should_never_drop_a_private_object_beside_unrelated_rows(extra, rows, same_id_row, seeded):
    """The rows hold ids 1 and 2, the records from before the scan. Such a row, which disagrees with
    nothing, leaves their read "likely" at full severity. Planted records have other ids: confirmed."""
    result = run(Referenced(extra, rows), ROUTES, seed_canaries=seeded)
    if seeded or not same_id_row:
        assert "FK-BL001" in confirmed(result)
        return
    found = [f for f in result["findings"] if f["test_id"] == "FK-BL001"]
    assert found and {(f["proof_outcome"], f["severity"]) for f in found} == {("likely", "high")}


class Excerpts(Board):
    """A feed that shows every post's text to everyone signed in, under ids of its own."""

    def __call__(self, request):
        if request.url.path == "/api/feed" and request.headers.get("Authorization") in USERS:
            rows = [
                {"id": "f" + r["id"], "postId": r["id"], "body": r["text"]} for r in self.records.values()
            ]
            return httpx.Response(200, json=rows)
        return super().__call__(request)


def test_should_not_confirm_when_the_feed_shows_the_planted_marker():
    result = run(Excerpts(leaks=True), [*CRUD, ("GET", "/api/feed")])
    assert "FK-BL001" not in confirmed(result)
