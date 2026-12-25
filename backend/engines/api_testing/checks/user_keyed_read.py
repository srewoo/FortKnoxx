"""FK-BL002: a route keyed by a user id (``/allocations/{userId}``). Works on HTML and JSON alike:
compare what the attacker gets to the owner's own view and to the attacker's own view.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import httpx

from engines.api_testing.actions import act
from engines.api_testing.checks.read_oracle import (
    cross_user_page,
    cross_user_record,
    is_record,
    make_view,
    page_ratio,
    page_text,
    reflects,
    stable,
)
from engines.api_testing.context import ContextEngine, _json, _unwrap, collection_of
from engines.api_testing.evidence import Step
from engines.api_testing.identities import IdentitySession
from engines.api_testing.privacy import marked_private, marked_public, personal_data
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success


def _doubt(engine: ContextEngine, template: str, attacker: str, owner_id: str, owner_view: str) -> str:
    """Why the owner's page may be meant for this reader; empty when nothing suggests it."""
    if attacker in engine.privileged:
        return f"'{attacker}' is an administrator ({engine.privileged[attacker]}), so reading it may be intended."
    if owner_id in engine.listings.get((collection_of(template), attacker), set()):
        return "the application itself lists this user to the reader, so it may be shared by design."
    doc = _unwrap(_json(owner_view))
    if marked_public(doc):
        return "the data says itself that it is public."
    if isinstance(doc, dict | list) and not (personal_data(doc) or marked_private(doc)):
        return "nothing in the data marks it as private, so it may be a public profile."
    return ""


def _told_apart(view: dict[str, Any], owner_path: str, own_path: str) -> bool:
    """Both reads worked and differ, by the id in the page or by the text."""
    theirs, mine = view["owner"], view["own"]
    if theirs is None or mine is None:
        return False
    if reflects(theirs, owner_path) and reflects(mine, own_path):
        return True
    if is_record(theirs) and is_record(mine):
        return stable(make_view(theirs, theirs, ())) != stable(make_view(mine, mine, ()))
    return page_ratio(page_text(theirs), page_text(mine)) < 0.98


class _Keyed:
    """The three phases of one read of another user's page or record."""

    def __init__(self, url: str, sessions: tuple[IdentitySession, ...], ids: tuple[str, str]) -> None:
        self.owner, self.attacker, self.anon = sessions
        self.url, self.owner_id = url, ids[0]
        self.attacker_url = url.replace(*ids)
        self.paths = (urlsplit(url).path, urlsplit(self.attacker_url).path)
        self.view: dict[str, Any] = {}

    def oracle(self, resp: httpx.Response | None) -> Verdict:
        theirs, mine = self.view["owner"] or "", self.view["own"] or ""
        owner_path, own_path = self.paths
        about_owner = (
            resp is not None and reflects(resp.text, owner_path) and not reflects(resp.text, own_path)
        )
        if not is_record(theirs) or about_owner:
            return cross_user_page(resp, theirs, mine, owner_path, own_path)
        record = make_view(theirs, self.view["again"] or theirs, (self.owner_id,))
        record.own = self.view["own"]
        return cross_user_record(resp, record)

    async def read_all(self) -> list[Step]:
        """The owner's page twice (what differs is not part of it), the attacker's own, and anonymous."""
        asked = {
            "owner": (self.owner, self.url),
            "again": (self.owner, self.url),
            "own": (self.attacker, self.attacker_url),
            "hidden": (self.anon, self.url),
        }
        steps = []
        for name, (session, url) in asked.items():
            resp, step = await act("baseline", session, "GET", url)
            text = resp.text if is_real_success(resp) else None
            self.view[name] = resp if name == "hidden" else text
            steps.append(step)
        return steps

    async def control(self) -> Run:  # the attacker reading their OWN object must not look like the owner's
        resp, step = await act("control", self.attacker, "GET", self.attacker_url)
        return Run([step], verdict=self.oracle(resp))

    async def attack(self) -> Run:
        resp, step = await act("attack", self.attacker, "GET", self.url)
        return Run([step], verdict=self.oracle(resp))


def cross_user_read(
    template: str,
    url: str,
    owner: IdentitySession,
    attacker: IdentitySession,
    anon: IdentitySession,
    *,
    engine: ContextEngine,
    owner_id: str,
    attacker_id: str,
) -> ProofTest:
    read = _Keyed(url, (owner, attacker, anon), (owner_id, attacker_id))
    name = attacker.identity.name

    async def baseline() -> Run:
        steps = await read.read_all()
        # Anonymous must be refused, or this is public, not a cross-user problem.
        ok = _told_apart(read.view, *read.paths) and not read.oracle(read.view["hidden"]).passed
        if doubt := _doubt(engine, template, name, owner_id, read.view["owner"] or ""):
            test.max_outcome, test.cap_reason = "likely", doubt
        return Run(steps, ok=ok)

    test = ProofTest(
        "FK-BL002",
        "Broken Object Level Authorization (read)",
        "CWE-639",
        "high",
        template,
        baseline,
        read.control,
        read.attack,
        description=f"'{name}' read the data at {template} belonging to '{owner.identity.name}'; the page matched "
        "the owner's own view and not the attacker's.",
    )
    return test
