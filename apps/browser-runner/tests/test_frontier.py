"""Which addresses count as the same screen, and which are no address at all. Needs no browser process."""

from __future__ import annotations

import pytest

pytest.importorskip("playwright", reason="playwright is not installed in this environment")

from fkx_browser.crawl import Frontier, state_key  # noqa: E402


class _OpenGate:
    class job:  # noqa: N801 - stands in for the gate's ``job`` attribute
        max_depth = 5

    def openable(self, _url: str) -> bool:
        return True


@pytest.mark.parametrize(
    ("one", "other"),
    [
        ("http://a.test/item/1", "http://a.test/item/2"),
        ("http://a.test/#/item/1", "http://a.test/#/item/22"),
        ("http://a.test/u/5f2b1c9e8d7a6b5c4d3e2f1a", "http://a.test/u/6f2b1c9e8d7a6b5c4d3e2f1b"),
        ("http://a.test/s?q=x", "http://a.test/s?q=y"),
    ],
)
def test_addresses_that_differ_in_an_id_or_a_value_are_one_screen(one, other):
    assert state_key(one) == state_key(other)


def test_different_screens_stay_different():
    assert len({state_key(f"http://a.test/{p}") for p in ("item/1", "user/1", "item/1/edit", "item/v2")}) == 4


def test_a_link_that_is_no_address_is_left_out():
    frontier = Frontier(_OpenGate())
    frontier.add("http://[", 0)
    frontier.add("http://a.test/x", 0)
    assert [url for url, _ in frontier.queue] == ["http://a.test/x"]


def test_what_the_pages_lead_to_comes_before_what_the_scan_already_knew():
    frontier = Frontier(_OpenGate())
    frontier.add("http://a.test/", 0)
    frontier.known.extend(["http://a.test/api/users/1", "http://a.test/shop"])
    assert frontier.next() == ("http://a.test/", 0)
    frontier.add("http://a.test/shop", 1)
    assert [frontier.next(), frontier.next(), frontier.next()] == [
        ("http://a.test/shop", 1), ("http://a.test/api/users/1", 0), None,
    ]  # fmt: skip
