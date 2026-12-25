"""Whether an answer is a listing of a collection, what its rows are, and which object a row shows.

A listing is a JSON list, or an object in which exactly one value is a list (with two, the one named
after the collection's last path segment), or whose single wrapper (``data``, ``result``) holds such a
list. A null where the list would be (a Go nil slice) is an empty listing. An empty listing is only
believed when nothing but paging fields stands beside it: ``{"data": [], "message": "warming up"}``
may not be the collection.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import httpx

from engines.api_testing.object_ids import ENVELOPES, id_in, names_of

MORE_KEYS = ("next", "nextpage", "nextcursor", "nexttoken", "nextpagetoken", "hasmore", "hasnext",
             "hasnextpage")  # fmt: skip
BARE_TOTALS = ("total", "count")  # also what an order or a basket calls its sum
TOTAL_KEYS = ("totalcount", "totalitems", "totalresults")
PAGE_COUNTS = ("totalpages", "pagecount")
META_WRAPPERS = ("meta", "pagination", "paging", "pageinfo", "links")
# Beside a bare total, these say which it is.
PAGING_KEYS = ("page", "perpage", "pagesize", "limit", "offset", "skip", "size", "currentpage", "cursor",
               "previous", "prev", *PAGE_COUNTS, *MORE_KEYS)  # fmt: skip
_META = frozenset((*PAGING_KEYS, *BARE_TOTALS, *TOTAL_KEYS, *META_WRAPPERS, "lastpage"))
_WRAPPERS = (*ENVELOPES, "response", "payload", "_embedded")
_MAX_DEPTH = 2
NOT_JSON = object()  # told apart from a body that is the JSON ``null``


def parsed(resp: httpx.Response | None) -> Any:
    try:
        return resp.json() if resp is not None else NOT_JSON
    except ValueError:
        return NOT_JSON


# Lists an envelope carries beside its rows; never the rows themselves.
_SIDE_LISTS = frozenset(("errors", "warnings", "links", "included"))


def _only_paging(doc: dict[str, Any], holder: str) -> bool:
    """Whether nothing beside ``holder`` could be saying "this is not the collection yet".

    Paging fields, annotations (``@context``), flags and numbers (``success: true``, ``code: 200``) and
    empty side lists pass; a text such as ``message`` or ``status: "loading"`` does not.
    """
    for key, value in doc.items():
        name = str(key).lower().removeprefix("hydra:").replace("_", "")
        plain = isinstance(value, bool | int | float) or (name in _SIDE_LISTS and not value)
        if key != holder and not (name in _META or name.startswith("@") or plain):
            return False
    return True


def _the_list(doc: dict[str, Any], segment: str) -> tuple[str, list[Any]] | None:
    lists = [(k, v) for k, v in doc.items() if isinstance(v, list) and str(k).lower() not in _SIDE_LISTS]
    if len(lists) > 1:
        lists = [(k, v) for k, v in lists if str(k).lower() == segment]
    return lists[0] if len(lists) == 1 else None


def rows_in(doc: Any, collection_url: str, depth: int = 0) -> list[Any] | None:
    """The elements of the listing ``doc`` is; ``None`` when it is not one."""
    if doc is None or isinstance(doc, list):
        return doc or []
    if not isinstance(doc, dict):
        return None
    segment = names_of(collection_url)[1]
    if any(isinstance(v, list) for v in doc.values()):
        if (found := _the_list(doc, segment)) is None:
            return None
        key, rows = found
        return rows if rows or _only_paging(doc, key) else None
    wrapped = [k for k in doc if str(k).lower() in (*_WRAPPERS, segment)]
    if len(wrapped) == 1 and doc[wrapped[0]] is not None and depth < _MAX_DEPTH:
        rows = rows_in(doc[wrapped[0]], collection_url, depth + 1)
        return rows if rows or (rows is not None and _only_paging(doc, wrapped[0])) else None
    nil = [k for k, v in doc.items() if v is None]
    return [] if len(nil) == 1 and _only_paging(doc, nil[0]) else None


def row_record(row: Any, collection_url: str, keys: tuple[str, ...] = ()) -> dict[str, Any] | None:
    """The object a row shows: the row itself when it has an id, else what it wraps under ``node``, the
    object's name or its only key."""
    if not isinstance(row, dict):
        return None
    wrappers = ("node", names_of(collection_url)[0], *ENVELOPES)
    inner = [v for k, v in row.items() if len(row) == 1 or str(k).lower() in wrappers]
    candidates = (row, *(v for v in inner if isinstance(v, dict)))
    return next((d for d in candidates if id_in(d, collection_url, keys) is not None), None)


def _grouped(row: Any, names: tuple[str, ...]) -> Iterator[dict[str, Any]]:
    """Objects a row keeps under the collection's own name: folders that hold the notes."""
    for key, value in row.items():
        if str(key).lower() in names:
            for child in value if isinstance(value, list) else [value]:
                if isinstance(child, dict):
                    yield child
                    yield from _grouped(child, names)


def records(doc: Any, collection_url: str, keys: tuple[str, ...] = ()) -> list[dict[str, Any]] | None:
    """The listed objects; ``None`` when ``doc`` is not a listing. A list with a row that has no id
    (notices, error details) is not one."""
    if (rows := rows_in(doc, collection_url)) is None:
        return None
    found: list[dict[str, Any]] = []
    for row in rows:
        if (record := row_record(row, collection_url, keys)) is None:
            return None
        found += [record, *_grouped(record, names_of(collection_url))]
    return found


def row_ids(doc: Any, collection_url: str, keys: tuple[str, ...] = ()) -> set[str]:
    """The ids of the listed objects. What else is nested in a row (comments, tags) has ids of other things."""
    found = records(doc, collection_url, keys) or []
    return {rid for record in found if (rid := id_in(record, collection_url, keys)) is not None}
