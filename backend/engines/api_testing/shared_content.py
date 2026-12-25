"""What other users' listings and feeds say about one object: shown, possibly shown, or not.

``SHOWN``: a row with the object's id carries its marker, agrees on every field both have and they
have two, or is the same row. ``MAYBE``: a row with its id disagrees with nothing but says too
little, or a row under an id of its own holds its whole marker. A row that disagrees is another
record which happens to share the id.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from engines.api_testing.object_ids import ENVELOPES, names_of

if TYPE_CHECKING:
    from engines.api_testing.context import ContextEngine, Resource

SHOWN, MAYBE = "shown", "maybe"
MAYBE_LISTED = "the object may be listed to other users by design."
# The values the scan puts into what it creates: canaries, create tags and form markers.
_MARKER = re.compile(
    r"fkx-[a-z0-9_]+-[0-9a-f]{12}|fortknoxx-probe-[0-9a-f]{8}|fkx-[0-9a-f]{8}", re.IGNORECASE
)
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")
# Counters and clocks change between two reads of one row, so they say nothing about which row it is.
_VOLATILE_WORDS = frozenset("count views likes updated modified at time date timestamp datetime".split())
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_CUT_MARKS = ".\u2026 "
_MARKER_PART = 12  # this much of a marker, cut off, is still the marker
_SHORTEST_CUT, _SHORTEST_MARKED_CUT = 5, 3


def _agrees(full: str, shown: str) -> bool:
    """The row's value is the object's, or a cut or excerpt of it."""
    full, shown = full.casefold(), shown.casefold()
    if full == shown:
        return True
    cut = shown.strip(_CUT_MARKS)
    if shown.startswith(("...", "\u2026")) or shown.endswith(("...", "\u2026")):
        return len(cut) >= _SHORTEST_MARKED_CUT and cut in full
    return len(cut) >= _SHORTEST_CUT and full.startswith(cut)


def _carries(value: str, marker: str) -> bool:
    value = value.casefold().rstrip(_CUT_MARKS)
    start = value.find(marker[:_MARKER_PART])
    return marker in value or (start >= 0 and marker.startswith(value[start:]))


def _volatile(key: str, value: str) -> bool:
    words = _WORD.findall(key)
    if words and words[-1].lower() in _VOLATILE_WORDS:
        return True
    return value in ("True", "False") or _NUMBER.fullmatch(value) is not None


def _telling(own: dict[str, str], row: dict[str, str]) -> list[str]:
    """The fields both have that can tell one record from another. The author always can."""
    return [
        key for key in own.keys() & row.keys()
        if key == "@owner" or not (_volatile(key, own[key]) or _volatile(key, row[key]))
    ]  # fmt: skip


def _disagrees(own: dict[str, str], row: dict[str, str]) -> bool:
    return any(
        own[key] != row[key] if key == "@owner" else not _agrees(own[key], row[key])
        for key in _telling(own, row)
    )


def _shows(own: dict[str, str], row: dict[str, str], markers: set[str]) -> bool:
    if any(_carries(value, marker) for marker in markers for value in row.values()):
        return True
    if own and own == row:
        return True
    return len(_telling(own, row)) >= 2 and not _disagrees(own, row)


def _has_id(engine: ContextEngine, res: Resource, rid: str, row: dict[str, str]) -> bool:
    """A row that says which object it refers to (``postId``) is believed over its own id."""
    singular = names_of(res.collection)[0]
    ids = {res.rid, *res.ids}
    if refs := {row[k] for k in (f"{singular}Id", f"{singular}_id") if k in row}:
        return bool(refs & ids)
    return rid in ids or any(row.get(k) == res.rid for k in engine.item_keys.get(res.collection, ()))


def seen_elsewhere(engine: ContextEngine, res: Resource) -> str:
    """``SHOWN``, ``MAYBE`` or empty, from what other ordinary users were listed on any route."""
    wrappers = ("", names_of(res.collection)[0], *ENVELOPES)  # not a "product" inside a cart line
    own = dict(res.content)
    markers = {m.casefold() for value in own.values() for m in _MARKER.findall(value)}
    found = ""
    for identity, entries in engine.shown.items():
        if identity in (res.owner, "anonymous") or identity in engine.privileged:
            continue
        for key, rid, content in entries:
            row = dict(content)
            if key in wrappers and _has_id(engine, res, rid, row):
                if _shows(own, row, markers):
                    return SHOWN
                if not _disagrees(own, row):
                    found = MAYBE
            elif any(marker in value.casefold() for marker in markers for value in row.values()):
                found = MAYBE
    return found
