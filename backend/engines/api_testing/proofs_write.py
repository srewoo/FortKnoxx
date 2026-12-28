"""Write-side access proofs (task 2.2 retrofit of ``write_access_probe``; base of FK-BL005…, FK-MA001).

The old probe reported any 2xx from user B as a finding. These proofs
confirm by **read-back as the owner**: B's change must actually be visible
to A (or A's object must actually be gone). Every object created here goes
into the scan's creation ledger and is deleted in ``cleanup``.
"""

from __future__ import annotations

import secrets
from typing import Any

from engines.api_testing import built
from engines.api_testing.actions import act
from engines.api_testing.created import Made
from engines.api_testing.identities import IdentitySession
from engines.api_testing.object_ids import tagged_row_id
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success
from engines.api_testing.tracked import Tracked
from engines.specialized.write_access_probe import _BENIGN

UPDATE_METHODS = ("PUT", "PATCH")
_NO_SUCH_METHOD = (404, 405, 501)
_BODY_REJECTED = (400, 409, 413, 415, 422)


def missing(what: str, why: str = "") -> Verdict:
    return Verdict(False, "read_back", what, undecided=why)


def update_methods(allowed: set[str]) -> list[str]:
    """Which of PUT and PATCH an item route accepts; a route declared for any method gets both."""
    return [m for m in UPDATE_METHODS if m in allowed or "ANY" in allowed]


def unusable(method: str, status: int | None) -> str:
    """Why a writer's change to their *own* record shows the test cannot work; empty when it can."""
    if status in _NO_SUCH_METHOD:
        return f"not run: the route does not accept {method} (HTTP {status})"
    if status in _BODY_REJECTED:
        return f"not run: the application rejected the test body (HTTP {status})"
    if status is not None and status >= 500:
        return f"not run: the test write failed (HTTP {status})"
    return ""


async def _owner_sees(t: Tracked, owner: IdentitySession, made: Made, marker: str) -> tuple[bool, list]:
    """Does the owner's own read show ``marker``? Falls back to the owner's list when the item page can't say."""
    read, step = await act("read_back", owner, "GET", made.url)
    if read is None or (read.status_code < 500 and read.status_code not in (404, 405)):
        return is_real_success(read) and marker in read.text, [step]
    listing, l_step = await act("read_back", owner, "GET", t.collection_url)
    try:
        doc = listing.json() if is_real_success(listing) else None
    except ValueError:
        doc = None
    return tagged_row_id(doc, t.collection_url, marker) == made.rid, [step, l_step]


class _Update:
    """B overwrites A's record with one method; only what an owner reads back decides."""

    def __init__(self, t: Tracked, owner: IdentitySession, attacker: IdentitySession, method: str) -> None:
        self.t, self.owner, self.attacker, self.method = t, owner, attacker, method
        self.target: Made | None = None
        self.proven_to_work = False  # the method and body changed the writer's own record

    async def _write(self, label: str, writer: IdentitySession, made: Made) -> tuple[str, Any]:
        if done := await built.write(self.t.ledger, label, writer, self.method, made):
            return done
        marker = f"fkx-{secrets.token_hex(4)}"
        # Every text field carries the marker: which of them the object keeps differs per application.
        body = {k: marker if isinstance(v, str) else v for k, v in _BENIGN.items()}
        _, step = await act(label, writer, self.method, made.url, body)
        return marker, step

    async def baseline(self) -> Run:
        created = await self.t.create("setup", self.owner, _BENIGN)
        self.target = created.made
        return Run(created.steps, ok=bool(created.made), why=created.why)

    async def control(self) -> Run:
        """B's own record first (does the write work at all?), then A's must not show that write."""
        assert self.target is not None  # noqa: S101 - the baseline created it
        created = await self.t.create("setup", self.attacker, _BENIGN)
        steps = list(created.steps)
        if created.made is None:
            return Run(steps, verdict=missing("attacker could not create a control object"))
        marker, w_step = await self._write("control", self.attacker, created.made)
        steps.append(w_step)
        if why := unusable(self.method, w_step.status):
            return Run(steps, ok=False, why=why)
        if w_step.status is not None and w_step.status < 400:
            own, seen = await _owner_sees(self.t, self.attacker, created.made, marker)
            steps += seen
            if not own:
                why = "not run: the test change did not show afterwards, even on the writer's own record"
                return Run(steps, ok=False, why=why)
            self.proven_to_work = True
        hit, seen = await _owner_sees(self.t, self.owner, self.target, marker)
        return Run(
            [*steps, *seen], verdict=Verdict(hit, "read_back", f"marker {'visible' if hit else 'absent'}")
        )

    async def attack(self) -> Run:
        assert self.target is not None  # noqa: S101 - the baseline created it
        marker, w_step = await self._write("attack", self.attacker, self.target)
        hit, seen = await _owner_sees(self.t, self.owner, self.target, marker)
        why = "" if self.proven_to_work or w_step.status == 404 else unusable(self.method, w_step.status)
        verdict = Verdict(hit, "read_back", f"marker {'visible' if hit else 'absent'}", undecided=why)
        return Run([w_step, *seen], verdict=verdict)


def cross_user_update_proof(
    collection_url: str,
    *,
    owner: IdentitySession,
    attacker: IdentitySession,
    test_id: str = "FK-BL005",
    template: str | None = None,
    method: str = "PUT",
) -> ProofTest:
    """BOLA write: B overwrites A's object; confirmed when A reads back B's marker."""
    t = Tracked(collection_url)
    update = _Update(t, owner, attacker, method)
    return t.owned_by(
        ProofTest(
            test_id,
            "Broken Object Level Authorization (write)",
            "CWE-639",
            "high",
            template or collection_url,
            update.baseline,
            update.control,
            update.attack,
            method=method,
            description=f"Another user's {method} changed an object, and the owner read the change back.",
        )
    )


def cross_user_delete_proof(
    collection_url: str,
    *,
    owner: IdentitySession,
    attacker: IdentitySession,
    test_id: str = "FK-BL006",
    template: str | None = None,
) -> ProofTest:
    """B deletes A's object; confirmed when A's read-back no longer finds it. Each run recreates it."""
    t = Tracked(collection_url)

    async def baseline() -> Run:
        created = await t.create("setup", owner, _BENIGN)
        if created.made is None:
            return Run(created.steps, ok=False, why=created.why)
        read, r_step = await act("baseline", owner, "GET", created.made.url)
        return Run([*created.steps, r_step], ok=is_real_success(read))

    async def _delete_as(label: str, deleter: IdentitySession) -> Run:
        created = await t.create("setup", owner, _BENIGN)
        if created.made is None:
            return Run(created.steps, verdict=missing("setup failed", created.why))
        _, d_step = await act(label, deleter, "DELETE", created.made.url)
        read, r_step = await act("read_back", owner, "GET", created.made.url)
        gone = read is not None and read.status_code in (404, 410)
        seen = f"owner read-back HTTP {getattr(read, 'status_code', None)}"
        return Run([*created.steps, d_step, r_step], verdict=Verdict(gone, "read_back", seen))

    async def control() -> Run:
        # Same check, legitimate request: nobody deletes; the object must still be there.
        created = await t.create("setup", owner, _BENIGN)
        if created.made is None:
            return Run(created.steps, ok=False, why=created.why)
        read, r_step = await act("control", owner, "GET", created.made.url)
        gone = read is not None and read.status_code in (404, 410)
        return Run([*created.steps, r_step], verdict=Verdict(gone, "read_back", "no-delete control"))

    async def attack() -> Run:
        return await _delete_as("attack", attacker)

    return t.owned_by(
        ProofTest(
            test_id,
            "Broken Object Level Authorization (delete)",
            "CWE-639",
            "high",
            template or collection_url,
            baseline,
            control,
            attack,
            description="Another user deleted an object; the owner's read-back returned 404.",
        )
    )
