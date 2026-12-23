"""Looking around must not change the target, and names, not ids, can identify objects."""

from __future__ import annotations

import json

import pytest

from engines.api_testing.context import ContextEngine, natural_keys
from engines.api_testing.safe_get import is_safe_to_open


@pytest.mark.parametrize(
    "path",
    [
        "/logout",
        "/user/log-out",
        "/createdb",
        "/api/create",
        "/admin/reset",
        "/users/{id}/delete",
        "/db/init",
        "/seed",
        "/users/enable",
        "/orders/approve",
        "/set-role",
        "/items?action=delete",
    ],
)
def test_addresses_that_do_something(path):
    assert not is_safe_to_open(path)


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/users/created",
        "/creators",
        "/orders/cancelled",
        "/initiatives",
        "/seeds",
        "/blog/{id}",
        "/me",
        "/updates",
        "/settings",
        "/addresses",
        "/subscribers",
        "/runs",
        "/items?sort=added",
    ],
)
def test_addresses_that_only_show_something(path):
    assert is_safe_to_open(path)


def test_objects_named_by_their_route_parameter():
    routes = ["/books", "/books/{title}", "/users/{id}"]
    engine = ContextEngine(item_keys=natural_keys(routes))
    engine.add_self("a", "alice")
    engine.add_self("b", "bob")
    listing = json.dumps({"Books": [{"title": "x", "user": "alice"}, {"title": "y", "user": "bob"}]})
    for name in ("a", "b"):
        engine.observe(name, "GET", "/books", "/books", 200, listing)
    engine.finalize()
    owned = {r.rid: (r.owner, r.private) for r in engine.resources.values()}
    assert owned == {"x": ("a", False), "y": ("b", False)}


@pytest.mark.parametrize(
    "doc", [{"id": 1, "tags": [{"id": 2}]}, {"a": [{"id": 1}], "b": [{"id": 2}]}, {"n": []}]
)
def test_only_an_obvious_listing_is_unwrapped(doc):
    engine = ContextEngine()
    engine.observe("a", "GET", "/x", "/x", 200, json.dumps(doc))
    assert not engine.listings
