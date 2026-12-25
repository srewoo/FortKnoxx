"""The two proofs a scan needs before it may delete what one of its creates made.

An id is new only when a reader's listing, read immediately before the create, did not have it, and
the same listing read afterwards shows everything it did before plus that id. A listing that says it
is one page of several, or that could not grow, proves nothing about what it left out.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from engines.api_testing import listing, object_ids
from engines.api_testing.created_object import Made, read_listing, stored_view
from engines.api_testing.identities import IdentitySession

_ENVELOPE = ("data", "result")
_WRAPPERS = (*listing.META_WRAPPERS, *_ENVELOPE)
_OBJECT = ("id", "uuid", "currency", "subtotal", "tax", "discount", "shipping")
_SMALLEST_PAGE = 10  # no common paginator serves fewer rows than this unless asked to


def _sums_up(doc: dict[str, Any], shown: int) -> bool:
    """Whether a bare ``total`` beside the rows is a property of an object, not a count of rows: the
    envelope is an object, or nothing says it is paged and it holds fewer rows than any page would."""
    names = {str(key).lower().replace("_", "") for key in doc}
    return bool(names & set(_OBJECT)) or (shown < _SMALLEST_PAGE and not names & set(listing.PAGING_KEYS))


def _says_more(doc: Any, shown: int, depth: int = 0, *, beside_rows: bool = True) -> bool:
    if not isinstance(doc, dict):
        return False
    sums_up = beside_rows and _sums_up(doc, shown)
    for key, value in doc.items():
        name = str(key).lower().replace("_", "")
        number = value if isinstance(value, int) and not isinstance(value, bool) else 0
        if (
            (name in listing.MORE_KEYS and value)
            or (name in listing.TOTAL_KEYS and number > shown)
            or (name in listing.BARE_TOTALS and number > shown and not sums_up)
            or (name in listing.PAGE_COUNTS and number > 1)
        ):
            return True
        inner = name in _ENVELOPE
        if depth < 2 and name in _WRAPPERS and _says_more(value, shown, depth + 1, beside_rows=inner):
            return True
    return False


def _is_page(resp: httpx.Response, doc: Any, shown: int) -> bool:
    total = resp.headers.get("x-total-count", "")
    return "next" in resp.links or (total.isdigit() and int(total) > shown) or _says_more(doc, shown)


@dataclass
class Listed:
    """The ids each reader was listed, and whose listing says it is only a part."""

    rows: dict[str, set[str]] = field(default_factory=dict)  # identity -> ids
    parts: set[str] = field(default_factory=set)
    docs: list[Any] = field(default_factory=list)

    @property
    def ids(self) -> set[str]:
        return set().union(*self.rows.values())

    def add(self, identity: str, resp: httpx.Response, url: str, keys: tuple[str, ...]) -> None:
        doc = listing.parsed(resp)
        if listing.records(doc, url, keys) is None:
            return  # not a listing, so it proves nothing
        self.docs.append(doc)
        self.rows[identity] = listing.row_ids(doc, url, keys)
        if _is_page(resp, doc, len(listing.rows_in(doc, url) or ())):
            self.parts.add(identity)

    def was_absent(self, rid: str, after: Listed) -> bool:
        """``self``: read before the create. True only when ``rid`` is shown to be new."""
        return rid not in self.ids and any(
            name not in self.parts | after.parts
            and rid in after.rows.get(name, ())
            and before <= after.rows[name]
            for name, before in self.rows.items()
        )


async def take(url: str, sessions: tuple[IdentitySession, ...], keys: tuple[str, ...]) -> Listed:
    listed = Listed()
    for session in sessions:
        resp, _ = await read_listing(session, url)
        if resp is not None:
            listed.add(session.identity.name, resp, url, keys)
    return listed


async def both_proofs(made: Made, keys: tuple[str, ...]) -> bool:
    """Whether the object at ``made.rid`` may be written to and deleted: it was not there before this
    create, and reading it back shows the create's marker."""
    url = made.collection_url
    after = await take(url, (made.session, *made.also), keys)
    if not made.before.was_absent(made.rid, after):
        return False
    held = await stored_view(made, keys)
    if held is not None:
        return held
    rows = (r for doc in after.docs for r in listing.records(doc, url, keys) or ())  # no item GET
    return any(object_ids.id_in(r, url, keys) == made.rid and object_ids.own_holds(r, made.tag) for r in rows)
