"""FK-BL013 on an object the user already has: a number that can never be negative is stored as -1.

Creating a throwaway object proves little when the server keeps whatever it is
sent. An object the application made itself is the better witness: the field is
part of its own model, and it held a sensible value before. The owner sets a
quantity, price or stock count to -1, reads the object back, and puts the
original value back whatever happened.

Only an object that is provably the user's is touched: one they created, one
that names them as owner, or one only they can list. The response must show
that very object (its id), with the field at its top level or under a single
wrapper key. A PUT sends the whole object back with the one field changed, so
nothing else is lost, and afterwards the whole object is compared.

Only fields that have no negative meaning anywhere are tried; a balance, an
amount or a discount can be negative by design and is left to the create-side
test, which reports for review only. Never run on production.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urljoin

from engines.api_testing.actions import act
from engines.api_testing.checks.read_targets import nearby
from engines.api_testing.context import ID_KEYS, ContextEngine, Resource, _json, collection_of
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success

logger = logging.getLogger(__name__)
NEVER_NEGATIVE = ("quantity", "qty", "price", "cost", "stock")
REFUSED = -1
MAX_ROUTES = 10
OWNER = "primary"
_VOLATILE = re.compile(r"updated|modified|version|etag", re.IGNORECASE)  # change on every write, by design
Found = tuple[tuple[str, ...], str, Any]  # where the object is in the response, the field, its value


def _field_of(obj: Any, ids: tuple[str, ...]) -> tuple[str, Any] | None:
    """A never-negative number at the top of ``obj``, if ``obj`` is the object with one of ``ids``."""
    if not isinstance(obj, dict) or not any(str(obj.get(k)) in ids for k in ID_KEYS):
        return None
    for key, value in obj.items():
        is_number = isinstance(value, int | float) and not isinstance(value, bool)
        if key.lower() in NEVER_NEGATIVE and is_number and value >= 0:
            return key, value
    return None


def find_field(doc: Any, ids: tuple[str, ...]) -> Found | None:
    """The field to try: in the object itself, or in the same object under one wrapper key (``{"order": {…}}``).

    A number in a nested object belongs to something else (the product of a cart item) and is never used.
    """
    if (top := _field_of(doc, ids)) is not None:
        return (), *top
    for key, value in doc.items() if isinstance(doc, dict) else ():
        if (inner := _field_of(value, ids)) is not None:
            return (key,), *inner
    return None


def _at(doc: Any, path: tuple[str, ...]) -> dict[str, Any]:
    for key in path:
        doc = doc.get(key) if isinstance(doc, dict) else None
    return doc if isinstance(doc, dict) else {}


def _is_own(res: Resource) -> bool:
    """Created by the user, naming the user as owner, or listed by the user and by nobody else."""
    return res.owner == OWNER and (res.basis in ("created_by", "owner_field") or res.private is True)


def own_update_tests(
    engine: ContextEngine, routes: list[tuple[str, str]], base_url: str, sessions: dict[str, IdentitySession]
) -> list[ProofTest]:
    """One test per item route that can be read and written and has an object that is provably the first user's."""
    if OWNER not in sessions:
        return []
    methods: dict[str, set[str]] = {}
    for method, template in routes:
        methods.setdefault(template.rstrip("/"), set()).add(method)
    base, tests = base_url.rstrip("/") + "/", []
    for template, allowed in sorted(methods.items()):
        write = next((m for m in ("PATCH", "PUT") if m in allowed), "PUT" if "ANY" in allowed else None)
        one_id = len(re.findall(r"\{[^}]+\}", template)) == 1 and template.endswith("}")
        if write is None or not one_id or not allowed & {"GET", "ANY"}:
            continue
        head = template[: template.rindex("{")]
        here = [
            (r, head + r.rid) for r in engine.resources.values() if r.collection == collection_of(template)
        ]
        own = [(r, p) for r, p in here or nearby(engine, template) if _is_own(r)]
        if own:
            res, path = own[0]
            url = urljoin(base, path.lstrip("/"))
            tests.append(_test(write, url, template, sessions[OWNER], res.ids or (res.rid,)))
    return engine.capped("tests on a user's own record", tests, MAX_ROUTES)


class _Object:
    """The object under test: reads it, writes one field, and knows what it looked like at the start."""

    def __init__(self, method: str, url: str, owner: IdentitySession, ids: tuple[str, ...]) -> None:
        self.method, self.url, self.owner, self.ids = method, url, owner, ids
        self.path: tuple[str, ...] = ()
        self.field = ""
        self.original: dict[str, Any] | None = None

    async def read(self, label: str) -> tuple[dict[str, Any], Any]:
        response, step = await act(label, self.owner, "GET", self.url)
        doc = _json(response.text) if is_real_success(response) else None
        if self.original is None and (found := find_field(doc, self.ids)) is not None:
            self.path, self.field = found[0], found[1]
            self.original = _at(doc, self.path)
        return _at(doc, self.path), step

    async def write(self, label: str, value: Any) -> Any:
        # PUT replaces the object, so it gets all of it back; PATCH gets the one field.
        assert self.original is not None  # noqa: S101 - only called after a successful read
        body = {self.field: value} if self.method == "PATCH" else {**self.original, self.field: value}
        return (await act(label, self.owner, self.method, self.url, body))[1]

    async def restore(self) -> list[str]:
        """Write the original value back; the fields that still differ afterwards (none when all is well)."""
        if self.original is None:
            return []
        await self.write("cleanup", self.original[self.field])
        now, _ = await self.read("read_back")
        keys = {*now, *self.original}
        changed = sorted(k for k in keys if now.get(k) != self.original.get(k) and not _VOLATILE.search(k))
        if changed:
            logger.warning("own-object test could not restore %s (%s)", self.url, ", ".join(changed))
        return changed


def _test(method: str, url: str, template: str, owner: IdentitySession, ids: tuple[str, ...]) -> ProofTest:
    obj = _Object(method, url, owner, ids)

    async def baseline() -> Run:
        _, step = await obj.read("baseline")
        return Run([step], ok=obj.original is not None)

    async def _try(label: str, value: Any) -> Run:
        w_step = await obj.write(label, value)
        now, r_step = await obj.read("read_back")
        stored = now.get(obj.field)
        return Run(
            [w_step, r_step], verdict=Verdict(stored == REFUSED, "read_back", f"{obj.field} is {stored}")
        )

    async def control() -> Run:  # writing the value it already has must not look like the flaw
        return await _try("control", obj.original[obj.field])

    async def attack() -> Run:
        run = await _try("attack", REFUSED)
        test.description = (
            f"A user set {obj.field} of their own object at {template} to {REFUSED} and the server stored it. "
            f"A negative {obj.field} usually turns a charge into a credit. "
            f"The scan put {obj.original[obj.field]} back."
        )
        return run

    async def cleanup() -> None:
        changed = await obj.restore()
        if changed:
            test.left_data = True  # type: ignore[attr-defined]  # reported by the runner
            test.description += (
                f" It could NOT be put back as it was: please check {', '.join(changed)} at {url} "
                f"({obj.field} was {obj.original[obj.field]})."
            )

    test = ProofTest(
        "FK-BL013", "A value that should be rejected is accepted", "CWE-1284", "medium", template,
        baseline, control, attack, cleanup=cleanup, method=method,
        description=f"A never-negative number in an object at {template} was set to {REFUSED} by its owner.",
    )  # fmt: skip
    return test
