"""Is an object private to its owner, and is an identity privileged (PRD F3).

Both answers come from what the application itself showed, so a test can never
prove a flaw on content that is shared by design or on a read that an
administrator is meant to have.

* Private: the owner is listed the object and another ordinary user is not, or
  the object says it is private. An object the application lists to another
  ordinary user is not private, whatever it says (see ``shared_content.py``).
* Privileged: declared as an administrator, or measured: it alone may open an
  administration route, or it is listed every record the others own on top of more.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from engines.api_testing.listing import row_record, rows_in
from engines.api_testing.object_ids import ID_KEYS
from engines.api_testing.shared_content import MAYBE, SHOWN, seen_elsewhere

if TYPE_CHECKING:
    from engines.api_testing.context import ContextEngine, Resource

ADMINISH = re.compile(
    r"(?:^|/|_|-)(?:admin|administration|manage(?:ment)?|internal|staff|ops|debug|metrics)(?:$|/|_|-)",
    re.IGNORECASE,
)
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_PERSONAL = frozenset(
    "email emails emailaddress phone phonenumber mobile address birth birthday birthdate dob ssn nationalid "
    "passport balance salary income card cardnumber creditcard iban accountno accountnum accountnumber "
    "password secret token apikey".split()
)
# "wallet_address" or "website address" is published on purpose, unlike a home address.
_PUBLIC_ADDRESS = frozenset(("wallet", "contract", "web", "website", "public"))


def _personal_key(key: str) -> bool:
    """Whole words only: "headphones" is not a phone."""
    words = [w.lower() for w in _WORD.findall(key)]
    if "address" in words and _PUBLIC_ADDRESS.intersection(words):
        return False
    pairs = (a + b for a, b in zip(words, words[1:], strict=False))
    return any(name in _PERSONAL for name in (*words, *pairs, "".join(words)))


def marked_private(doc: Any) -> bool:
    if not isinstance(doc, dict):
        return False
    flags = {str(k).lower().replace("_", ""): v for k, v in doc.items()}
    if flags.get("private") is True or flags.get("isprivate") is True:
        return True
    if flags.get("public") is False or flags.get("ispublic") is False:
        return True
    return str(flags.get("visibility", "")).lower() == "private"


def marked_public(doc: Any) -> bool:
    """A private marker wins: "published" also describes a post only its author may see."""
    if not isinstance(doc, dict) or marked_private(doc):
        return False
    flags = {str(k).lower().replace("_", ""): v for k, v in doc.items()}
    if any(flags.get(k) is True for k in ("public", "ispublic", "published", "ispublished")):
        return True
    if str(flags.get("status", "")).lower() == "published":
        return True
    return str(flags.get("visibility", "")).lower() == "public"


def fingerprint(obj: dict[str, Any], skip: tuple[str, ...]) -> frozenset[tuple[str, str]]:
    """The plain fields of an object, without its identifiers."""
    return frozenset(
        (str(k), str(v))
        for k, v in obj.items()
        if k not in skip and isinstance(v, str | int | float) and v != ""
    )


def parts(row: Any, key: str = "", depth: int = 0) -> Iterator[tuple[str, dict[str, Any]]]:
    """A listed row (key ``""``) and every object nested in it, with the key it sits under; ``*`` for
    one too deep to be the row's subject. A feed may wrap the post it shows."""
    if isinstance(row, list):
        for item in row:
            yield from parts(item, key, depth)
    elif isinstance(row, dict):
        yield key if depth < 2 else "*", row
        for name, value in row.items():
            yield from parts(value, str(name).lower(), depth + 1)


def shown_parts(doc: Any, collection_url: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """``parts`` of every row an answer lists, also rows without an id of their own (a feed may call it
    ``postId``). The object a row only wraps is shown as a row too."""
    rows = doc if isinstance(doc, list) else None
    if isinstance(doc, dict) and not any(key in doc for key in ID_KEYS):  # with one, it is a record
        rows = rows_in(doc, collection_url)
    for row in rows or ():
        if not isinstance(row, dict):
            continue
        yield from parts(row)
        record = row_record(row, collection_url)
        if record is not None and record is not row:
            yield "", record


def personal_data(doc: Any) -> bool:
    """A field that is about a person wherever it appears, at any depth. A flag about such a field
    ("emailVerified": true) holds none of it."""
    if isinstance(doc, list):
        return any(personal_data(item) for item in doc)
    if not isinstance(doc, dict):
        return False
    return any(
        (_personal_key(str(key)) and value not in (None, "") and not isinstance(value, bool))
        or personal_data(value)
        for key, value in doc.items()
    )


def _sole_openers(engine: ContextEngine) -> dict[str, str]:
    """Identities that alone could open an administration route every other user was refused."""
    found = {}
    for template, seen in engine.route_status.items():
        opened = [i for i, status in seen.items() if 200 <= status < 300]
        refused = [i for i, status in seen.items() if status in (401, 403)]
        if ADMINISH.search(template) and len(opened) == 1 and refused and len(refused) == len(seen) - 1:
            found[opened[0]] = f"only this user could open {template}"
    return found


def _see_everything(engine: ContextEngine) -> dict[str, str]:
    """Identities listed every record each other user owns, and more than any of them."""
    found = {}
    for collection in {c for c, _ in engine.listings}:
        rows = {
            i: ids
            for (c, i), ids in engine.listings.items()
            if c == collection and i not in engine.privileged
        }
        for name, seen in rows.items():
            others = {i: ids for i, ids in rows.items() if i != name}
            if others and all(
                ids and ids < seen and _owns(engine, collection, i, ids) for i, ids in others.items()
            ):
                found[name] = (
                    f"it is listed other users' records in {collection} that they cannot see of each other"
                )
    return found


def _owns(engine: ContextEngine, collection: str, identity: str, ids: set[str]) -> bool:
    """Every listed record is the identity's own, by more than the listing itself."""
    records = [engine.resources.get((collection, rid)) for rid in ids]
    return all(r and r.owner == identity and r.basis in ("created_by", "owner_field") for r in records)


def _private(engine: ContextEngine, res: Resource, shown: bool) -> bool | None:
    collection, rid, owner = res.collection, res.rid, res.owner
    others = [
        ids
        for (c, i), ids in engine.listings.items()
        if c == collection and i not in (owner, "anonymous") and i not in engine.privileged
    ]
    offered = (collection, rid) in engine.offered or any(rid in ids for ids in others)
    if offered or res.marked_public or shown:
        return False
    listed_to_owner = rid in engine.listings.get((collection, owner), set())
    return True if res.marked_private or (listed_to_owner and others) else None


def decide(engine: ContextEngine) -> None:
    for name, how in {**_sole_openers(engine), **_see_everything(engine)}.items():
        engine.privileged.setdefault(name, how)
    for key, res in list(engine.resources.items()):
        seen = seen_elsewhere(engine, res)
        res.maybe_listed = seen == MAYBE
        res.private = _private(engine, res, seen == SHOWN)
        if res.basis == "listed_only" and res.private is not True:
            del engine.resources[key]
