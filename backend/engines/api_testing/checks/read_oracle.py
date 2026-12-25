"""Whose data came back? The oracles for cross-user reads.

Strongest first: a value the owner planted, an owner field that names the owner,
then the response compared with the owner's own view of the same object. A read
is refused only when the application refused it or sent something that is
plainly not that object; when nothing can tell, the verdict is undecided.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

from engines.api_testing.canary import CANARY, CanaryRegistry
from engines.api_testing.context import ID_KEYS, ContextEngine, _id_of, _json, _owner_value, _unwrap
from engines.api_testing.proof import Verdict, is_real_success

_TAGS = re.compile(r"(?is)<(script|style)\b.*?</\1>|<[^>]+>")
_SPACE = re.compile(r"\s+")
_PAGE_CAP = 40_000
# Values that change between two requests for the same object say nothing about which object it is.
_VOLATILE_KEY = re.compile(
    r"(?i:timestamp|nonce|request_?id|trace|etag|csrf|expires|served|generated)|_at$|[a-z]At$"
)
_CANNOT_TELL = (
    "the response had no owner field and no planted value and did not match the owner's own view, "
    "so it cannot be told whose data it is"
)


@dataclass
class View:
    """The owner's own answer for the object, and the reader's answer for one of theirs."""

    text: str
    ids: tuple[str, ...] = ()
    volatile: set[str] = field(default_factory=set)
    own: str | None = None

    @property
    def doc(self) -> Any:
        return _unwrap(_json(self.text))


def leaves(doc: Any, path: str = "") -> dict[str, Any]:
    """Every text and number in ``doc`` by path; identifiers, flags and nulls left out."""
    if isinstance(doc, dict):
        items = [
            (k, v) for k, v in doc.items() if not (_VOLATILE_KEY.search(k) or (not path and k in ID_KEYS))
        ]
    elif isinstance(doc, list):
        items = [(str(i), v) for i, v in enumerate(doc)]
    else:
        return {} if doc is None or isinstance(doc, bool) else {path: doc}
    return {p: v for key, value in items for p, v in leaves(value, f"{path}.{key}").items()}


def make_view(first: str, second: str, ids: tuple[str, ...]) -> View:
    """Two reads by the owner: whatever differs between them is not part of the object."""
    one, two = leaves(_unwrap(_json(first))), leaves(_unwrap(_json(second)))
    return View(first, ids, {p for p, v in one.items() if two.get(p) != v})


def stable(view: View) -> dict[str, Any]:
    return {p: v for p, v in leaves(view.doc).items() if p not in view.volatile}


def _same_page(text: str, view: View, private: bool | None) -> tuple[str, str]:
    if view.own is not None and page_text(view.own) == page_text(text):
        return (
            "unknown",
            "the answer was the same for the reader's own object, so it does not depend on the object",
        )
    if text == view.text and private:
        return "same", ""
    if view.own is not None and page_text(text) == page_text(view.text):
        return "same", ""
    return "unknown", _CANNOT_TELL


def compare(text: str, view: View, private: bool | None) -> tuple[str, str]:
    """``same`` object as the owner sees, plainly a ``different`` one, or ``unknown`` with why."""
    doc, owners = _unwrap(_json(text)), view.doc
    if text.strip() in ("", "null", "{}", "[]") or doc in ({}, []):
        return "different", ""
    if not isinstance(owners, dict | list) or not isinstance(doc, dict | list):
        return _same_page(text, view, private)
    wanted, got = stable(view), leaves(doc)
    matches = bool(wanted) and all(got.get(p) == v for p, v in wanted.items())
    if isinstance(doc, dict) and isinstance(owners, dict):
        their_id, asked = _id_of(doc), _id_of(owners)
        if their_id is not None and asked is not None and their_id not in (*view.ids, asked):
            return "different", ""
        if their_id is not None and matches:
            return "same", ""
    own = leaves(_unwrap(_json(view.own))) if view.own is not None else None
    if own is not None and all(own.get(p) == v for p, v in wanted.items()):
        return (
            "unknown",
            "the owner's object and the reader's own look the same, so they cannot be told apart",
        )
    if matches and (own is not None or private):
        return "same", ""
    return ("different", "") if own is not None and own == got else ("unknown", _CANNOT_TELL)


def refused(resp: httpx.Response | None) -> Verdict | None:
    """The verdict when there is no successful answer to read: refused, or nothing learned."""
    if resp is None or resp.status_code >= 500:
        why = f"the request failed (HTTP {getattr(resp, 'status_code', None)}), so nothing was learned"
        return Verdict(False, "read_back", why, undecided=why)
    if not is_real_success(resp):
        return Verdict(False, "read_back", f"HTTP {resp.status_code}")
    return None


def owner_signal(
    resp: httpx.Response | None,
    owner: str,
    engine: ContextEngine,
    registry: CanaryRegistry | None,
    view: View | None,
    private: bool | None,
) -> Verdict:
    if (early := refused(resp)) is not None:
        return early
    if registry and any(registry.owner_of(m.group(0)) == owner for m in CANARY.finditer(resp.text)):
        return Verdict(True, "marker", "owner's canary present")
    doc = _unwrap(_json(resp.text))
    owner_val = _owner_value(doc) if isinstance(doc, dict) else None
    if owner_val and engine.owner_identity(owner_val) == owner:
        return Verdict(True, "read_back", f"owner field = {owner_val}")
    if view is None:
        return Verdict(False, "read_back", "no owner signal", undecided=_CANNOT_TELL)
    relation, why = compare(resp.text, view, private)
    if relation == "same" and private is not False:
        return Verdict(True, "read_back", "same content as the owner's own view")
    if relation == "same":
        why = "the application also lists this object to other users, so reading it proves nothing"
    return Verdict(False, "read_back", "no owner signal", undecided=why)


def is_record(body: str) -> bool:
    return isinstance(_unwrap(_json(body)), dict | list)


def cross_user_record(resp: httpx.Response | None, view: View) -> Verdict:
    """As :func:`cross_user_page`, for JSON: by its values, since two users' records may read alike."""
    if (early := refused(resp)) is not None:
        return early
    relation, why = compare(resp.text, view, None)
    detail = f"compared with the owner's and the reader's own record: {relation}"
    return Verdict(relation == "same", "read_back", detail, undecided=why if relation == "unknown" else "")


def page_text(body: str) -> str:
    """The words a reader sees, without markup: so two renders of the same data compare equal."""
    return _SPACE.sub(" ", _TAGS.sub(" ", body[:_PAGE_CAP])).strip().lower()


def page_ratio(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio() if a and b else 0.0


def reflects(body: str, path: str) -> bool:
    """The page is about ``path``: a server-rendered app repeats the id in a form action or link."""
    return path in body


def cross_user_page(
    resp: httpx.Response | None,
    owner_view: str,
    attacker_own: str,
    owner_path: str,
    own_path: str,
    *,
    same: float = 0.9,
    margin: float = 0.05,
) -> Verdict:
    """Passes when ``resp`` is the owner's protected resource, not the reader's own.

    Two signals, either is enough: the page repeats the owner's id and not the reader's
    (works when per-user data looks alike), or its text matches the owner's view and not the reader's.
    """
    if (early := refused(resp)) is not None:
        return early
    body = resp.text
    if owner_path and reflects(body, owner_path) and not reflects(body, own_path):
        return Verdict(True, "read_back", f"page is about {owner_path}, not the reader's {own_path}")
    page, own = page_text(body), page_text(attacker_own)
    like_owner, like_self = page_ratio(page, page_text(owner_view)), page_ratio(page, own)
    passed = like_owner >= same and like_owner >= like_self + margin
    # Only the reader's own page, word for word, or one unlike the owner's is a refusal.
    unsure = not passed and page != own and (like_self < same or like_owner >= same)
    return Verdict(
        passed,
        "read_back",
        f"matches owner {like_owner:.2f} vs own {like_self:.2f}",
        undecided="the page matched neither the owner's view nor the reader's own" if unsure else "",
    )
