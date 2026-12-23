"""Write-side access proofs (task 2.2 retrofit of ``write_access_probe``; base of FK-BL005…, FK-MA001).

The old probe reported any 2xx from user B as a finding. These proofs
confirm by **read-back as the owner**: B's change must actually be visible
to A (or A's object must actually be gone). Every object created here is
tracked and deleted in ``cleanup``.
"""

from __future__ import annotations

import secrets
from typing import Any

from engines.api_testing.actions import act
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success
from engines.specialized.write_access_probe import _BENIGN, _OWNER_KEYS, WriteAccessProbe


def _body(resp) -> dict[str, Any]:
    try:
        doc = resp.json()
    except (ValueError, AttributeError):
        return {}
    doc = doc.get("data", doc) if isinstance(doc, dict) else {}
    return doc if isinstance(doc, dict) else {}


def missing(what: str) -> Verdict:
    return Verdict(False, "read_back", what)


def _names(resp, rid: str, marker: str) -> bool:
    """The listing holds the object ``rid`` and that object carries ``marker``."""
    try:
        doc = resp.json()
    except ValueError:
        return False
    rows = doc.get("data", doc) if isinstance(doc, dict) else doc
    rows = rows if isinstance(rows, list) else []
    return any(isinstance(o, dict) and str(o.get("id")) == str(rid) and marker in str(o) for o in rows or [])


async def _owner_sees(t: _Tracker, owner: IdentitySession, rid: str, marker: str) -> tuple[bool, list]:
    """Does the owner's own read of ``rid`` show ``marker``? Falls back to the owner's list when the item page errors."""
    read, step = await act("read_back", owner, "GET", t.item(rid))
    if read is None or read.status_code < 500:
        return is_real_success(read) and marker in read.text, [step]
    listing, l_step = await act("read_back", owner, "GET", t.collection_url)
    return is_real_success(listing) and _names(listing, rid, marker), [step, l_step]


class _Tracker:
    """Objects created during a proof, deleted afterwards by their creator."""

    def __init__(self, collection_url: str) -> None:
        self.collection_url = collection_url.rstrip("/")
        self.created: list[tuple[IdentitySession, str]] = []
        self.left: list[str] = []  # what the application would not delete

    def item(self, rid: str) -> str:
        return f"{self.collection_url}/{rid}"

    async def create(self, label: str, session: IdentitySession, extra: dict | None = None):
        resp, step = await act(label, session, "POST", self.collection_url, {**_BENIGN, **(extra or {})})
        rid = WriteAccessProbe._created_id(resp) if resp is not None and resp.status_code < 400 else None
        if rid:
            self.created.append((session, rid))
        return rid, resp, step

    async def cleanup(self) -> None:
        for session, rid in reversed(self.created):
            resp, _ = await act("cleanup", session, "DELETE", self.item(rid))
            if resp is None or resp.status_code not in (200, 202, 204, 404, 410):
                self.left.append(self.item(rid))
        self.created.clear()

    def owned_by(self, test: ProofTest) -> ProofTest:
        """Clean up after ``test`` and say so in it when the application keeps what was created."""

        async def cleanup() -> None:
            await self.cleanup()
            if self.left:
                test.left_data = True  # type: ignore[attr-defined]  # reported by the runner
                test.description += (
                    " The application refused to delete what this test created. Please remove: "
                    + ", ".join(self.left)
                    + "."
                )

        test.cleanup = cleanup
        return test


def cross_user_update_proof(
    collection_url: str,
    *,
    owner: IdentitySession,
    attacker: IdentitySession,
    test_id: str = "FK-BL005",
    template: str | None = None,
) -> ProofTest:
    """BOLA write: B overwrites A's object; confirmed when A reads back B's marker."""
    t = _Tracker(collection_url)
    state: dict[str, Any] = {}

    async def baseline() -> Run:
        rid, resp, step = await t.create("setup", owner)
        state["a_rid"] = rid
        return Run([step], ok=bool(rid))

    async def _overwrite_then_read(label: str, writer: IdentitySession, rid: str, victim_rid: str) -> Run:
        marker = f"fkx-{secrets.token_hex(4)}"
        # Every text field carries the marker: which of them the object keeps differs per application.
        body = {k: marker if isinstance(v, str) else v for k, v in _BENIGN.items()}
        _, w_step = await act(label, writer, "PUT", t.item(rid), body)
        hit, steps = await _owner_sees(t, owner, victim_rid, marker)
        return Run(
            [w_step, *steps], verdict=Verdict(hit, "read_back", f"marker {'visible' if hit else 'absent'}")
        )

    async def control() -> Run:
        b_rid, _, step = await t.create("setup", attacker)
        if not b_rid:
            return Run([step], verdict=missing("attacker could not create a control object"))
        run = await _overwrite_then_read("control", attacker, b_rid, state["a_rid"])
        return Run([step, *run.steps], verdict=run.verdict)

    async def attack() -> Run:
        return await _overwrite_then_read("attack", attacker, state["a_rid"], state["a_rid"])

    return t.owned_by(
        ProofTest(
            test_id,
            "Broken Object Level Authorization (write)",
            "CWE-639",
            "high",
            template or collection_url,
            baseline,
            control,
            attack,
            description="Another user's PUT changed an object, and the owner read the change back.",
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
    t = _Tracker(collection_url)

    async def baseline() -> Run:
        rid, _, step = await t.create("setup", owner)
        read, r_step = await act("baseline", owner, "GET", t.item(rid)) if rid else (None, None)
        return Run([s for s in (step, r_step) if s], ok=bool(rid) and is_real_success(read))

    async def _delete_as(label: str, deleter: IdentitySession) -> Run:
        rid, _, setup = await t.create("setup", owner)
        if not rid:
            return Run([setup], verdict=Verdict(False, "read_back", "setup failed"))
        _, d_step = await act(label, deleter, "DELETE", t.item(rid))
        read, r_step = await act("read_back", owner, "GET", t.item(rid))
        gone = read is not None and read.status_code in (404, 410)
        seen = f"owner read-back HTTP {getattr(read, 'status_code', None)}"
        return Run([setup, d_step, r_step], verdict=Verdict(gone, "read_back", seen))

    async def control() -> Run:
        # Same check, legitimate request: nobody deletes; the object must still be there.
        rid, _, setup = await t.create("setup", owner)
        read, r_step = await act("control", owner, "GET", t.item(rid)) if rid else (None, None)
        gone = read is None or read.status_code in (404, 410)
        return Run([s for s in (setup, r_step) if s], verdict=Verdict(gone, "read_back", "no-delete control"))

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


def forged_owner_proof(
    collection_url: str,
    *,
    owner: IdentitySession,
    attacker: IdentitySession,
    owner_id: str,
    test_id: str = "FK-MA001",
    template: str | None = None,
) -> ProofTest:
    """Mass assignment: B creates an object with ``UserId=A``; confirmed when it is stored as A's."""
    t = _Tracker(collection_url)

    def _stored_owner(resp) -> str | None:
        body = _body(resp)
        return next((str(body[k]) for k in _OWNER_KEYS if body.get(k) is not None), None)

    async def baseline() -> Run:
        rid, _, step = await t.create("baseline", attacker)
        return Run([step], ok=bool(rid))

    async def control() -> Run:
        rid, resp, step = await t.create("control", attacker)
        return Run(
            [step], verdict=Verdict(_stored_owner(resp) == str(owner_id), "read_back", "no forged field")
        )

    async def attack() -> Run:
        rid, resp, step = await t.create("attack", attacker, {"UserId": owner_id, "userId": owner_id})
        steps = [step]
        if rid:  # read back as the owner: the stored object must really be A's
            read, r_step = await act("read_back", owner, "GET", t.item(rid))
            steps.append(r_step)
            resp = read if is_real_success(read) else resp
        stored = _stored_owner(resp)
        return Run(steps, verdict=Verdict(stored == str(owner_id), "read_back", f"stored owner={stored}"))

    return t.owned_by(
        ProofTest(
            test_id,
            "Mass Assignment: client-controlled owner field",
            "CWE-915",
            "high",
            template or collection_url,
            baseline,
            control,
            attack,
            description=f"An object created by another user was stored as owned by user {owner_id}.",
        )
    )
