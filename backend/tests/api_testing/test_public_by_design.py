"""Content readable by design is reported as likely at most, never confirmed."""

from __future__ import annotations

import httpx
import pytest

from tests.api_testing.board_app import CRUD, USERS, Board, confirmed, run


class Feed(Board):
    """A leaking item route beside a feed that shows every record to everyone signed in."""

    def __init__(self, shape, **kwargs):
        super().__init__(**kwargs)
        self.shape = shape

    def __call__(self, request):
        if request.url.path == "/api/feed" and request.headers.get("Authorization") in USERS:
            return httpx.Response(200, json=[self.shape(r) for r in self.records.values()])
        return super().__call__(request)


@pytest.mark.parametrize(
    "shape",
    [
        lambda r: {"id": "f" + r["id"], "postId": r["id"], "text": r["text"]},
        lambda r: {"id": r["id"], "excerpt": r["text"]},
        lambda r: {"actor": "x", "post": {"id": r["id"], "text": r["text"]}},
    ],
    ids=["own-id-and-postId", "renamed-field", "nested-post"],
)
def test_should_not_confirm_a_read_of_content_a_feed_shows_to_other_users(shape):
    result = run(Feed(shape, leaks=True), [*CRUD, ("GET", "/api/feed")], seed_canaries=False)
    assert not confirmed(result)
    assert any(f["proof_outcome"] == "likely" for f in result["findings"])


@pytest.mark.parametrize(
    "extra", [{"published": True, "private": True}, {"status": "published", "visibility": "private"}]
)
def test_should_let_a_private_marker_win_over_published(extra):
    class Flagged(Board):
        def add(self, user, fields):
            return super().add(user, {**fields, **extra})

    assert "FK-BL001" in confirmed(run(Flagged(leaks=True), CRUD, seed_canaries=False))
