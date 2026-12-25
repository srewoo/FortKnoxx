"""A page only the signed-in user got, and how to tell whether an answer is still that page."""

from __future__ import annotations

from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import TYPE_CHECKING

import httpx

from engines.api_testing.login_identity import marker_in, shows_account
from engines.api_testing.login_signals import normalised, says_no_session

if TYPE_CHECKING:
    from engines.api_testing.identities import Identity

_COMPARED = 2000  # characters: enough to tell two pages apart, cheap to compare


def _text(resp: httpx.Response) -> str:
    return normalised(resp.text)[:_COMPARED]


def _kind(resp: httpx.Response) -> str:
    return resp.headers.get("content-type", "").split(";")[0].strip().lower()


def _likeness(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b, autojunk=False).ratio()


@dataclass(frozen=True)
class Probe:
    """Something only a signed-in user got."""

    url: str
    status: int
    kind: str
    own: str  # the signed-in answer, volatile parts blanked
    visitor_status: int
    visitor: str
    marker: str | None = None  # the user's name or id as the page showed it
    contains: str | None = None
    account: bool = False  # the marker is on an account's page, not merely echoed
    query: str | None = None  # a GraphQL query to post; otherwise the address is opened
    learned: bool = False  # adopted during the tests, so it may be something a test later removes

    @classmethod
    def seen(
        cls, identity: Identity, url: str, mine: httpx.Response, visitor: httpx.Response,
        contains: str | None = None,
    ) -> Probe:  # fmt: skip
        return cls(url, mine.status_code, _kind(mine), _text(mine), visitor.status_code, _text(visitor),
                   marker_in(identity, mine), contains, shows_account(mine))  # fmt: skip

    def same_page(self, resp: httpx.Response) -> bool:
        return _text(resp) == self.own

    def looks_like_a_visitor(self, resp: httpx.Response) -> bool:
        return resp.status_code == self.visitor_status and _text(resp) == self.visitor

    def still_shows(self, resp: httpx.Response, login_url: str) -> bool:
        """The recheck succeeded as it did before; merely not being refused is not enough."""
        if resp.status_code != self.status or _kind(resp) != self.kind:
            return False
        if says_no_session(resp, self.url, login_url):
            return False
        if self.contains and self.contains not in resp.text:
            return False
        if self.marker and self.marker not in resp.text:
            return False
        if self.visitor_status != self.status and not self.learned:
            # Visitors get another status altogether, so the wording need not match: a list
            # the scan itself added to is still the signed-in answer. Not for a page adopted
            # during the tests, which a test may have removed.
            return True
        body = _text(resp)
        return body == self.own or _likeness(body, self.visitor) <= _likeness(body, self.own)
