"""Finding an object again in what the target answers with, and deciding whether its id may be used.

Ids come from the target, so they are data: one with a slash, ``..``, ``?`` or
``#`` in it could turn a clean-up request into a request for something else and
is never put into a path.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

ID_KEYS = ("id", "_id", "uuid", "Id", "ID")
_CREATED_KEYS = ("insertedId", "inserted_id")
ENVELOPES = ("data", "result", "item", "record", "object", "resource")
# Sub-documents that are the object's own fields, not another object hanging off it.
_OWN_PARTS = ("attributes", "body", "content", "fields", "properties", "data")
_UNSAFE = re.compile(r"[/\\?#%\x00-\x1f\x7f]")
_MAX_ID = 256


def safe_segment(value: str) -> bool:
    """Whether ``value`` stays one path segment when put into a URL."""
    name = value.split(";", 1)[0]  # some servers drop ";..." before resolving "..", so "..;" climbs too
    return 0 < len(value) <= _MAX_ID and name not in ("", ".", "..") and not _UNSAFE.search(value)


def scalar_id(value: Any) -> str | None:
    """A string or number id, or MongoDB's ``{"$oid": …}``."""
    if isinstance(value, dict):
        value = value.get("$oid")
    if isinstance(value, bool) or not isinstance(value, str | int) or value == "":
        return None
    return str(value)


def names_of(collection_url: str) -> tuple[str, ...]:
    """What the collection calls one of its objects: ``/api/Notes`` gives ``note`` and ``notes``."""
    plural = urlsplit(collection_url).path.rstrip("/").rsplit("/", 1)[-1].lower()
    singular = plural[:-3] + "y" if plural.endswith("ies") else plural.removesuffix("s")
    return (singular, plural)


def id_in(record: dict[str, Any], collection_url: str, keys: tuple[str, ...] = ()) -> str | None:
    """The object's own id. ``keys``: names the item route uses, such as ``slug``; they win."""
    singular = names_of(collection_url)[0]
    wanted = (*keys, *ID_KEYS, *_CREATED_KEYS, f"{singular}Id", f"{singular}_id")
    return next((v for k in wanted if (v := scalar_id(record.get(k))) is not None), None)


def _envelopes(doc: Any, names: tuple[str, ...], depth: int = 0) -> Iterator[dict[str, Any]]:
    """The dicts that may be the created object, innermost first. Only wrappers that name this
    collection or are generic: a ``user`` inside an answer to a note create is its author."""
    if isinstance(doc, list) and len(doc) == 1:
        doc = doc[0]
    if not isinstance(doc, dict):
        return
    if depth < 3:
        for key, value in doc.items():
            if key.lower() in (*ENVELOPES, *names):
                yield from _envelopes(value, names, depth + 1)
    yield doc


def holds(obj: Any, tag: str) -> bool:
    """Case is ignored: an application may change the case of the text it stores."""
    return tag.casefold() in json.dumps(obj, default=str).casefold()


def own_holds(obj: dict[str, Any], tag: str) -> bool:
    """Whether ``tag`` is a value of one of the object's own fields. A parent that contains the
    tagged object, or a list of strings the tag was added to, holds it too, and deleting it would
    delete what the scan never made."""
    for key, value in obj.items():
        if isinstance(value, str) and tag.casefold() in value.casefold():
            return True
        if isinstance(value, dict) and key.lower() in _OWN_PARTS and own_holds(value, tag):
            return True
    return False


def records_of(doc: Any, collection_url: str) -> list[dict[str, Any]]:
    """The dicts in an answer that may be the object itself, innermost first."""
    return list(_envelopes(doc, names_of(collection_url)))


def record_of(doc: Any, collection_url: str, tag: str, keys: tuple[str, ...] = ()) -> dict[str, Any]:
    """The created object in a create response; ``{}`` when the answer holds none."""
    found = [  # a parent of the tagged object is never the created one, whatever id it has
        d
        for d in records_of(doc, collection_url)
        if id_in(d, collection_url, keys) is None or own_holds(d, tag) or not holds(d, tag)
    ]
    with_id = [d for d in found if id_in(d, collection_url, keys) is not None]
    tagged = [d for d in with_id if holds(d, tag)]
    echoed = [d for d in found if holds(d, tag)]
    return next(iter(tagged or with_id or echoed), {})


def id_from_location(location: str, collection_url: str) -> str | None:
    """The id in a ``Location`` header, only when it points into this collection."""
    if not location:
        return None
    target = urlsplit(urljoin(collection_url.rstrip("/") + "/", location))
    home = urlsplit(collection_url)
    parent, _, last = target.path.rstrip("/").rpartition("/")
    if (target.scheme, target.netloc) != (home.scheme, home.netloc) or parent != home.path.rstrip("/"):
        return None
    return unquote(last) or None


def rows_of(doc: Any) -> Iterator[dict[str, Any]]:
    """Every object that is an element of a list, however deeply the listing is wrapped."""
    if isinstance(doc, list):
        for row in doc:
            if isinstance(row, dict):
                yield row
            yield from rows_of(row)
    elif isinstance(doc, dict):
        for value in doc.values():
            yield from rows_of(value)


def _holders(row: dict[str, Any], tag: str) -> Iterator[dict[str, Any]]:
    """The dicts in ``row`` that hold ``tag``, deepest first: the parent of a tagged object holds
    it too, and is not the object."""
    for value in row.values():
        for child in value if isinstance(value, list) else [value]:
            if isinstance(child, dict) and holds(child, tag):
                yield from _holders(child, tag)
    yield row


def tagged_row_id(
    doc: Any,
    collection_url: str,
    tag: str,
    keys: tuple[str, ...] = (),
    *,
    existing: frozenset[str] = frozenset(),
) -> str | None:
    """The id of the listed object whose own fields carry ``tag``. ``existing``: ids seen before
    the create; an object with one of those is not the scan's to claim."""
    for row in rows_of(doc):
        if not holds(row, tag):
            continue
        ids = (id_in(d, collection_url, keys) for d in _holders(row, tag) if own_holds(d, tag))
        rid = next((rid for rid in ids if rid is not None), None)
        if rid is not None and rid not in existing:
            return rid
    return None
