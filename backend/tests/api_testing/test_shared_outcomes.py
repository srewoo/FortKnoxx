"""What another user's listing or feed says about an object decides how a read of it is reported.

* shown: a row with its id carries its marker, agrees on two or more fields, or is the same row.
  Shared by design: ``likely`` at ``info``.
* possible: a row with its id disagrees with nothing and says too little. ``likely`` at full severity.
* not shown: no row with its id, or a field disagrees. ``confirmed``.
"""

from __future__ import annotations

import httpx
import pytest

from engines.api_testing.context import ContextEngine, Resource, _content
from engines.api_testing.privacy import parts
from engines.api_testing.shared_content import MAYBE, seen_elsewhere
from tests.api_testing.board_app import CRUD, USERS, Board, confirmed, run

SHOWN, POSSIBLE, NOT_SHOWN = "shown", "possible", "not_shown"
NOTE = "may be listed to other users by design"


class Feed(Board):
    """A leaking item route beside ``/api/feed``. ``words``: texts of the records from before the scan."""

    def __init__(self, shape, words=None, extra=None, rows=None, empty=False, **kwargs):
        self.shape, self.extra, self.rows = shape, extra or {}, rows
        super().__init__(leaks=True, **kwargs)
        for record, text in zip(self.records.values(), words or (), strict=False):
            record["text"] = text
        if empty:
            self.records.clear()
            self.owners.clear()

    def add(self, user, fields):
        return super().add(user, {**fields, **self.extra})

    def __call__(self, request):
        if request.url.path == "/api/feed" and request.headers.get("Authorization") in USERS:
            rows = self.rows
            if rows is None:
                rows = [self.shape(r) for r in self.records.values()]
            return httpx.Response(200, json=rows)
        return super().__call__(request)


def result_of(app, *, seed=False):
    return run(app, [*CRUD, ("GET", "/api/feed")], seed_canaries=seed)


def check(result, outcome, test_id="FK-BL001"):
    found = [f for f in result["findings"] if f["test_id"] == test_id]
    if outcome == NOT_SHOWN:
        assert test_id in confirmed(result)
        return
    assert not confirmed(result) and found
    assert {f["proof_outcome"] for f in found} == {"likely"}
    assert {f["severity"] for f in found} == {"high" if outcome == POSSIBLE else "info"}
    assert all((NOTE in f["description"]) == (outcome == POSSIBLE) for f in found)


def full(r):
    return {"id": r["id"], "text": r["text"]}


def excerpt(r):
    return {"id": r["id"], "excerpt": r["text"][:20]}


def excerpt_dots(r):
    return {"id": r["id"], "excerpt": r["text"][:20] + "..."}


def own_id(r):
    return {"id": "f" + r["id"], "postId": r["id"], "excerpt": r["text"][:20]}


def id_author(r):
    return {"id": r["id"], "authorId": r["authorId"]}


# The records the application already had (the reviewer's n1v.py, canaries off).
@pytest.mark.parametrize(
    ("shape", "outcome"),
    [
        (full, POSSIBLE),  # one field in common
        (excerpt, POSSIBLE),  # no field name in common, and no marker to recognise
        (excerpt_dots, POSSIBLE),
        (own_id, POSSIBLE),
        (id_author, POSSIBLE),  # the author only
        (dict, SHOWN),  # the same row
        (lambda r: {**r, "text": r["text"][:9]}, SHOWN),  # a cut of the text, and the author
        (lambda r: {**r, "text": "something else"}, NOT_SHOWN),
        (lambda r: {**r, "authorId": "7"}, NOT_SHOWN),
        (lambda r: {"id": "f" + r["id"], "text": r["text"]}, NOT_SHOWN),  # no row with its id
    ],
    ids=["full-text", "excerpt", "excerpt-dots", "own-id-postId", "id-author", "identical",
         "cut-and-author", "text-differs", "author-differs", "other-id"],
)  # fmt: skip
def test_should_report_a_record_by_what_a_feed_shows_of_it(shape, outcome):
    check(result_of(Feed(shape)), outcome)


# The records the scan planted (n1v.py, canaries on): the marker recognises them.
@pytest.mark.parametrize(
    ("shape", "outcome"),
    [
        (full, SHOWN),
        (excerpt, SHOWN),
        (excerpt_dots, SHOWN),
        (own_id, SHOWN),
        (id_author, POSSIBLE),
        # Both users' markers in one listing: a shared listing, as the canaries already judged it.
        (lambda r: {"id": "f" + r["id"], "body": r["text"]}, SHOWN),
    ],
    ids=["full-text", "excerpt", "excerpt-dots", "own-id-postId", "id-author", "marker-without-id"],
)
def test_should_report_a_planted_record_by_what_a_feed_shows_of_it(shape, outcome):
    result = result_of(Feed(shape, empty=True), seed=True)
    check(result, outcome)
    check(result, outcome, "FK-BL012")


# The reviewer's n1w.py: a feed shows every record unchanged.
@pytest.mark.parametrize(
    "words",
    [("Summer sale", "Winter sale"), ("Hello", "Goodbye"), ("the summer sale", "the winter sale"),
     ("thanks so much", "thanks so much")],
    ids=["two-words", "one-word", "three-words", "same-text-twice"],
)  # fmt: skip
def test_should_treat_an_identical_row_as_shown_whatever_its_text(words):
    check(result_of(Feed(dict, words=words)), SHOWN)


def both(row):
    return [row("1"), row("2")]


# The reviewer's d2.py: reference rows that happen to share the small ids.
@pytest.mark.parametrize(
    ("extra", "rows", "outcome"),
    [
        ({"status": "in_progress"}, [], NOT_SHOWN),
        ({"status": "in_progress"}, both(lambda i: {"id": i, "label": "in_progress"}), POSSIBLE),
        ({"category": "electronics"}, both(lambda i: {"id": i, "name": "electronics"}), POSSIBLE),
        ({"category": "electronics"}, both(lambda i: {"id": i, "category": "electronics"}), POSSIBLE),
        ({"category": "electronics"}, both(lambda i: {"id": i, "category": "books"}), NOT_SHOWN),
        ({"category": "electronics"},
         both(lambda i: {"id": "c" + i, "product": {"id": i, "kind": "electronics"}}), NOT_SHOWN),
        ({"date": "2026-12-01"}, both(lambda i: {"id": i, "day": "2026-12-01"}), POSSIBLE),
    ],
    ids=["no-rows", "status", "enum", "same-key", "key-differs", "nested-ref", "date"],
)  # fmt: skip
def test_should_judge_unrelated_rows_that_share_an_id(extra, rows, outcome):
    check(result_of(Feed(full, extra=extra, rows=rows)), outcome)


MARKED = "fkx-primary-0123456789ab"


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ({"id": "1", "text": MARKED[:12]}, SHOWN),
        ({"id": "1", "text": MARKED[:11]}, MAYBE),  # too little of the marker, but a cut of the text
        ({"id": "f1", "body": MARKED}, MAYBE),  # the whole marker, under an id of its own
        ({"id": "f1", "body": MARKED[:20]}, ""),
        ({"id": "1", "text": "another record"}, ""),
        ({"id": "1", "likes": 3}, MAYBE),
        ({"id": "1", "pinned": False, "deleted": False}, MAYBE),  # two flags say little
        ({"id": "c1", "postId": "2"}, ""),  # it says it is about another object
        ({"id": "1", "postId": "2"}, ""),
    ],
)
def test_should_judge_one_listed_row(row, expected):
    engine = ContextEngine()
    own = {"text": MARKED, "pinned": False, "deleted": False}
    res = Resource("/api/posts", "1", "primary", "created_by", 0.9, content=_content(own))
    engine.shown["secondary"] = {(key, str(part.get("id", "")), _content(part)) for key, part in parts(row)}
    assert seen_elsewhere(engine, res) == expected


@pytest.mark.parametrize(
    "rows",
    [
        lambda rows: {"edges": [{"cursor": "c", "node": r} for r in rows]},
        lambda rows: [{"article": r} for r in rows],
        lambda rows: {"hydra:member": [{"entry": r} for r in rows], "hydra:view": {"@id": "?page=1"}},
    ],
    ids=["relay", "single-key", "hydra"],
)
def test_should_recognise_a_wrapped_feed_row(rows):
    class Wrapping(Feed):
        def __call__(self, request):
            response = super().__call__(request)
            if request.url.path == "/api/feed" and response.status_code == 200:
                return httpx.Response(200, json=rows(response.json()))
            return response

    check(result_of(Wrapping(dict)), SHOWN)


@pytest.mark.parametrize(
    ("own", "row", "expected"),
    [
        ({"text": "hello there", "author": "1"}, {"text": "hello there", "author": "1", "views": 4}, SHOWN),
        ({"text": "hi all", "kind": "note", "views": 3}, {"text": "hi all", "kind": "note", "views": 4}, SHOWN),
        ({"text": "hi all", "kind": "a", "served_at": "x"}, {"text": "hi all", "kind": "a", "served_at": "y"},
         SHOWN),
        ({"text": "hi all", "kind": "a", "lastModified": "x"}, {"text": "hi all", "kind": "a",
         "lastModified": "y"}, SHOWN),
        ({"text": "hi all", "likeCount": "3"}, {"text": "hi all", "likeCount": "3"}, SHOWN),  # same row
        ({"text": "hi all", "rank": 3, "x": "1"}, {"text": "hi all", "rank": 3}, MAYBE),  # a number is no field
        ({"text": "hi all", "pinned": True}, {"text": "hi all", "pinned": False, "rank": 2}, MAYBE),
        ({"text": "hi all", "start_date": "2026-01-01"}, {"text": "hi all", "start_date": "2026-01-01",
         "z": "q"}, MAYBE),
        ({"text": "hi all", "format": "md"}, {"text": "hi all", "format": "html"}, ""),  # not a time
    ],
    ids=["views-added", "views-differ", "served-at", "camel-modified", "identical", "number",
         "boolean-differs", "date-suffix", "format-differs"],
)  # fmt: skip
def test_should_not_let_a_volatile_field_decide(own, row, expected):
    engine = ContextEngine()
    res = Resource("/api/posts", "1", "primary", "created_by", 0.9, content=_content(own))
    engine.shown["secondary"] = {("", "1", _content(row))}
    assert seen_elsewhere(engine, res) == expected
