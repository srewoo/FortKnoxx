"""FK-BL016: deleting another user's record through an HTML form (see ``form_write``)."""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from engines.api_testing.checks.form_common import User, find, finish, harmless, missing, new_marker, writable
from engines.api_testing.evidence import Step
from engines.api_testing.form_pages import Page, route_of
from engines.api_testing.form_rows import record_rows
from engines.api_testing.html_forms import CSRF_NAME, ID_SEGMENT, Field, Form, parse_page
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict

logger = logging.getLogger(__name__)
MAX_DELETES = 4


@dataclass
class _Delete:
    owner: User
    attacker: User
    create: Form
    field: str
    shape: tuple

    def __post_init__(self) -> None:
        self.made: list[tuple[str, Form]] = []
        self.leftover = False

    async def _make(self, label: str) -> tuple[str, Form | None, list[Step]]:
        """Create a record as the owner. Its delete form is the one that wasn't on the page before."""
        marker = new_marker()
        old_body, forms, before = await self.owner.open(label)
        create = find(forms, self.create)
        if create is None:
            return marker, None, [before]
        known = {f.record for f in forms if f.shape == self.shape}
        texts = {f.name: marker for f in create.fields if writable(f)}
        wrote = await self.owner.submit(label, create, create.payload(**texts))
        body, forms, after = await self.owner.open(label)
        same = [f for f in forms if f.shape == self.shape]
        new = [f for f in same if f.record not in known]
        # Deleting needs both: its record was not on the page before a create that succeeded, and its own row
        # holds the marker. A page that lost a record could have taken an old one in to fill the place.
        made = wrote.status is not None and wrote.status < 400 and known <= {f.record for f in same}
        found = new[0] if made and body and len(new) == 1 and _in_own_row(new[0], same, marker) else None
        if found and not _was_absent(
            found,
            [create, *(f for f in same if f.record != found.record)],
            self.owner.url,
            old_body or "",
            body or "",
        ):
            found = None
        if found:
            self.made.append((marker, found))
        elif wrote.status is not None and wrote.status < 400:
            self.leftover = True  # something may have been made, and no form is known to delete it
        return marker, found, [before, wrote, after]

    async def baseline(self) -> Run:
        _, form, steps = await self._make("baseline")
        return Run(steps, ok=form is not None)

    async def control(self) -> Run:  # nobody deletes: the record must still be there
        body, _, step = await self.owner.open("control")
        gone = body is None or self.made[0][0] not in body
        return Run([step], verdict=Verdict(gone, "read_back", "no-delete control"))

    async def attack(self) -> Run:
        marker, form, steps = await self._make("setup")
        if form is None:
            return Run(steps, verdict=missing("setup failed"))
        _, forms, fresh = await self.attacker.open("setup")
        if any(f.record == form.record and f.shape == form.shape for f in forms):
            return Run([*steps, fresh], verdict=missing("the page offers this delete to everyone"))
        wrote = await self.attacker.submit("attack", form, form.payload(_tokens(forms)))
        body, _, read = await self.owner.open("read_back")
        # The record made first must still be listed: an error page has neither, and proves nothing.
        gone = body is not None and marker not in body and self.made[0][0] in body
        return Run(
            [*steps, fresh, wrote, read],
            verdict=Verdict(gone, "read_back", "the owner's record is gone" if gone else "still there"),
        )

    async def cleanup(self) -> None:
        for marker, form in self.made:
            body, forms, _ = await self.owner.open("cleanup")
            now = find(forms, form)
            if now is not None:
                await self.owner.submit("cleanup", now, now.payload())
                body, _, _ = await self.owner.open("cleanup")
            if body is None or marker in body:
                self.leftover = True
                logger.warning("form check could not delete its record at %s", form.path)


def _in_own_row(form: Form, same: list[Form], marker: str) -> bool:
    shared = any(f.row == form.row and f.record != form.record for f in same)
    return not shared and marker in form.row_text


def _was_absent(form: Form, others: list[Form], url: str, before: str, after: str) -> bool:
    """Whether the page read before the create did not show this record, with or without a Delete
    button: nothing there named its own address or id, the page gained a row that is not a message,
    and no row that is gone lives on in the new one, or the other way round."""
    old_forms, links = parse_page(url, before)
    named = set().union(*map(_names, links), *(_names(f.action, f.fields) for f in old_forms))
    old, new = (Counter(record_rows(url, page)) for page in (before, after))
    mine = " ".join(form.row_text.split())
    same_record = any(row in mine or mine in row for row in old - new)
    return not _own(form, others) & named and new.total() > old.total() and not same_record


def _own(form: Form, others: list[Form]) -> set[str]:
    """What names this record and no other: its address up to the last id, and its id fields, without
    what ``others`` (the create form, the other records' delete forms) say too: a shared user or board."""
    names = _names(form.action, form.fields)
    paths = [n for n in names if n.startswith("/")]
    own = names - set(paths) | ({max(paths, key=len)} if paths else set())
    return own.difference(*(_names(f.action, f.fields) for f in others))


def _names(url: str, fields: tuple[Field, ...] = ()) -> set[str]:
    """What a link or form says which record it is about: the path up to an id, and id parameters."""
    target = urlsplit(url)
    segments = target.path.split("/")
    out = {"/".join(segments[: i + 1]) for i, s in enumerate(segments) if ID_SEGMENT.match(s)}
    pairs = [*parse_qsl(target.query), *((f.name, f.value) for f in fields if f.kind == "hidden")]
    out |= {f"{k}={v}" for k, v in pairs if k.lower().endswith("id") and v}
    return out


def _tokens(forms: list[Form]) -> Form:
    """Every CSRF field on the attacker's page, as one form to take them from."""
    fields = tuple(f for form in forms for f in form.fields if CSRF_NAME.search(f.name))
    return Form("POST", "", fields)


def delete_tests(
    owner: IdentitySession,
    attacker: IdentitySession,
    theirs: list[Page],
    mine: list[Page],
    routes: list[tuple[str, str]],
) -> list[ProofTest]:
    tests: dict[str, ProofTest] = {}
    for page in theirs:
        if "{" in page.template or page.template not in {p.template for p in mine}:
            continue
        creates = [
            (f, field)
            for f in page.forms
            if not f.is_delete and not f.record and harmless(f)
            if (field := next((x.name for x in f.fields if writable(x) and not x.value), None))
        ]
        # Seen on either user's page: proof that what is created here can be deleted again.
        seen = [*page.forms, *(f for p in mine if p.template == page.template for f in p.forms)]
        deletes = [f for f in seen if f.is_delete and f.record and harmless(f)]
        if len(creates) != 1 or not deletes:
            continue
        (create, field), target = creates[0], route_of(deletes[0], routes)
        case = _Delete(User(owner, page.url), User(attacker, page.url), create, field, deletes[0].shape)
        tests.setdefault(
            target,
            finish(
                ProofTest(
                    "FK-BL016",
                    "Broken Object Level Authorization (form delete)",
                    "CWE-639",
                    "high",
                    target,
                    case.baseline,
                    case.control,
                    case.attack,
                    description="Another user deleted a record the owner had just created, by submitting the delete form with "
                    "its id; it was gone from the owner's page.",
                ),
                case,
                deletes[0].effective_method,
            ),
        )
    return list(tests.values())
