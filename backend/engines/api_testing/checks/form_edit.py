"""FK-BL015: changing another user's record through an HTML form (see ``form_write``)."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from engines.api_testing.checks.form_common import User, find, finish, harmless, missing, new_marker, writable
from engines.api_testing.form_pages import Page, route_of
from engines.api_testing.html_forms import CSRF_NAME, Form
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict

logger = logging.getLogger(__name__)
MAX_EDITS = 8


_NOT_KEPT = frozenset({"hidden", "submit", "password", "file"})


def _kept(form: Form) -> dict[str, str]:
    """The values a user sees in the form and that must be the same again afterwards."""
    return {f.name: f.value for f in form.fields if f.kind not in _NOT_KEPT and not CSRF_NAME.search(f.name)}


def _same(now: Form, before: Form) -> bool:
    return all(now.value(name) == value for name, value in _kept(before).items())


def _refind(forms: list[Form], like: Form) -> Form | None:
    """``like`` again; its hidden values may have moved on (a version number) if it is the only such form."""
    same = [f for f in forms if f.shape == like.shape]
    return find(forms, like) or (same[0] if len(same) == 1 else None)


@dataclass
class _Edit:
    owner: User
    attacker: User
    theirs: Form  # the owner's form
    mine: Form  # the attacker's copy
    field: str

    def __post_init__(self) -> None:
        self.original: Form | None = None
        self.own_marker = ""
        self.leftover = False
        self.test: ProofTest | None = None

    async def baseline(self) -> Run:
        _, forms, seen = await self.owner.open("baseline")
        self.original = find(forms, self.theirs)
        _, forms, before = await self.attacker.open("baseline")
        own = find(forms, self.mine)
        if not (self.original and own):
            return Run([seen, before], ok=False)
        self.mine, self.own_marker = own, new_marker()
        wrote = await self.attacker.submit("baseline", own, own.payload(**{self.field: self.own_marker}))
        _, forms, after = await self.attacker.open("baseline")
        now = _refind(forms, own)
        works = now is not None and now.value(self.field) == self.own_marker
        body, _, shared = await self.owner.open("baseline")
        # A page both users change is shared on purpose: there is nothing to test.
        works = works and body is not None and self.own_marker not in body
        _, forms, offered = await User(self.attacker.session, self.owner.url).open("baseline")
        if find(forms, self.theirs) is not None and self.test is not None:
            # The application shows the attacker this record's edit form: editing it may be allowed (a team's
            # shared records). Only a person can tell, so this is never reported as proven.
            self.test.max_outcome = "likely"
        return Run([seen, before, wrote, after, shared, offered], ok=works)

    async def control(self) -> Run:  # the attacker's edit of their OWN record must not reach the owner
        body, _, step = await self.owner.open("control")
        if body is None:
            return Run([step], verdict=Verdict(True, "read_back", "the owner's page no longer opens"))
        return Run([step], verdict=Verdict(self.own_marker in body, "read_back", "the attacker's own edit"))

    async def attack(self) -> Run:
        marker = new_marker()
        _, forms, fresh = await self.attacker.open("setup")
        tokens = _refind(forms, self.mine)
        if tokens is None or self.original is None:
            return Run([fresh], verdict=missing("the attacker's form is gone"))
        payload = self.original.payload(tokens, **{self.field: marker})
        wrote = await self.attacker.submit("attack", self.original, payload)
        body, _, read = await self.owner.open("read_back")
        hit = body is not None and marker in body
        return Run(
            [fresh, wrote, read],
            verdict=Verdict(hit, "read_back", "the owner sees the change" if hit else "unchanged"),
        )

    async def cleanup(self) -> None:
        for user, form in ((self.attacker, self.mine), (self.owner, self.original)):
            if form is None or not self.own_marker:
                continue
            if not await self._restore(user, form):
                self.leftover = True
                logger.warning("form check could not restore '%s' at %s", self.field, form.path)

    async def _restore(self, user: User, form: Form) -> bool:
        _, forms, _ = await user.open("cleanup")
        now = _refind(forms, form)
        if now is None:
            return False
        if _same(now, form):
            return True
        await user.submit(
            "cleanup", now, now.payload(**_kept(form))
        )  # every field: the attack sends them all
        _, forms, _ = await user.open("cleanup")
        now = _refind(forms, form)
        return now is not None and _same(now, form)


def _edit_field(theirs: Form, mine: Form) -> str | None:
    """A text field that shows a stored value on both forms: anything else can't be put back."""
    return next((f.name for f in theirs.fields if writable(f) and f.value and mine.value(f.name)), None)


def _target(form: Form, others: list[Form]) -> Form | None:
    """The attacker's copy of ``form``, when the record ``form`` names was never offered to the attacker."""
    same = [o for o in others if o.shape == form.shape]
    if not form.record or not same or any(o.record == form.record for o in same):
        return None
    return same[0]


def edit_tests(
    owner: IdentitySession,
    attacker: IdentitySession,
    theirs: list[Page],
    mine: list[Page],
    routes: list[tuple[str, str]],
) -> list[ProofTest]:
    tests: dict[str, ProofTest] = {}
    for page in theirs:
        own = [(p, f) for p in mine if p.template == page.template for f in p.forms]
        for form in page.forms:
            copy = _target(form, [f for _, f in own])
            field = _edit_field(form, copy) if copy else None
            target = route_of(form, routes)
            if field is None or target in tests or form.is_delete or not harmless(form):
                continue
            url = next(p.url for p, f in own if f is copy)
            case = _Edit(User(owner, page.url), User(attacker, url), form, copy, field)
            tests[target] = finish(
                ProofTest(
                    "FK-BL015",
                    "Broken Object Level Authorization (form edit)",
                    "CWE-639",
                    "high",
                    target,
                    case.baseline,
                    case.control,
                    case.attack,
                    description=f"Another user changed '{field}' on this user's record by submitting the form with the "
                    "owner's id; the owner's page then showed the change.",
                ),
                case,
                form.effective_method,
            )
            case.test = tests[target]
    return list(tests.values())[:MAX_EDITS]
