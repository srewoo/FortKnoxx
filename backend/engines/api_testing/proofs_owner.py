"""FK-MA001: a client chooses who owns the record it creates.

Storing or echoing a field the client sent proves nothing: many applications
keep unknown fields and still take the owner from the session. The proof is
what the application reports afterwards. A plain create shows which field the
application itself fills with the owner; the forged create is proven only when
the *victim* reads the record back and that field names the victim. When records
carry no owner, the victim's own listing has to gain the record instead.
"""

from __future__ import annotations

from typing import Any

from engines.api_testing.actions import act
from engines.api_testing.context import OWNER_KEYS, _id_of, _json, _unwrap
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success
from engines.api_testing.proofs_write import _BENIGN
from engines.api_testing.tracked import Tracked

_AUDIT_KEYS = frozenset({"createdBy", "created_by"})  # who made it, which rightly stays the attacker
_SENT = ("UserId", "userId")


def _record(resp: Any) -> dict[str, Any]:
    doc = _unwrap(_json(resp.text)) if is_real_success(resp) else None
    return doc if isinstance(doc, dict) else {}


def _owners(doc: dict[str, Any]) -> dict[str, str]:
    values = {k: doc.get(k) for k in OWNER_KEYS if k not in _AUDIT_KEYS}
    flat = {k: _id_of(v) if isinstance(v, dict) else v for k, v in values.items()}
    return {k: str(v) for k, v in flat.items() if v not in (None, "")}


def _unknown(why: str) -> Verdict:
    return Verdict(False, "read_back", why, undecided=why)


class _Forge:
    def __init__(
        self, tracker: Tracked, owner: IdentitySession, attacker: IdentitySession, owner_id: str
    ) -> None:
        self.t, self.owner, self.attacker, self.owner_id = tracker, owner, attacker, owner_id
        self.fields: tuple[str, ...] = ()  # owner fields the application filled by itself
        self.control_rid: str | None = None

    async def baseline(self) -> Run:
        created = await self.t.create("baseline", self.attacker, _BENIGN)
        return Run(created.steps, ok=bool(created.made), why=created.why)

    async def control(self) -> Run:
        created = await self.t.create("control", self.attacker, _BENIGN)
        rid, made = created.rid, created.made
        self.control_rid, steps, doc = rid, list(created.steps), made.record if made else {}
        if made and not _owners(doc):
            read, r_step = await act("control", self.attacker, "GET", made.url)
            steps.append(r_step)
            doc = _record(read)
        owners = _owners(doc)
        self.fields = tuple(owners)
        preset = str(self.owner_id) in owners.values()
        return Run(steps, verdict=Verdict(preset, "read_back", "no forged field"))

    async def attack(self) -> Run:
        forged = dict.fromkeys((*_SENT, *self.fields), self.owner_id)
        created = await self.t.create("attack", self.attacker, {**_BENIGN, **forged}, also=(self.owner,))
        made, steps = created.made, created.steps
        if made is None:
            refused = Verdict(False, "read_back", "the create was refused", undecided=created.undecided)
            return Run(steps, verdict=refused)
        rid = made.rid
        read, r_step = await act("read_back", self.owner, "GET", made.url)
        if self.fields:
            return Run([*steps, r_step], verdict=self._by_owner_field(read))
        listing, l_step = await act("read_back", self.owner, "GET", self.t.collection_url)
        return Run([*steps, r_step, l_step], verdict=self._by_listing(listing, rid))

    def _by_owner_field(self, read: Any) -> Verdict:
        if read is None or read.status_code >= 500 or read.status_code == 405:
            return _unknown("the record could not be read back as the user it was supposed to belong to")
        if not is_real_success(read):
            return Verdict(False, "read_back", f"the named owner cannot read it (HTTP {read.status_code})")
        owners = _owners(_record(read))
        if not all(k in owners for k in self.fields):
            return _unknown("the read-back did not say who owns the record")
        took = all(owners[k] == str(self.owner_id) for k in self.fields)
        return Verdict(took, "read_back", f"stored owner={[owners[k] for k in self.fields]}")

    def _by_listing(self, listing: Any, rid: str) -> Verdict:
        doc = _unwrap(_json(listing.text)) if is_real_success(listing) else None
        ids = {_id_of(o) for o in doc if isinstance(o, dict)} if isinstance(doc, list) else set()
        if rid in ids and self.control_rid not in ids:
            return Verdict(True, "read_back", "the record appeared in the named owner's own list")
        return _unknown(
            "the application never says who owns a record, and the named owner's list does not show it"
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
    """Mass assignment: B creates an object with ``UserId=A``; confirmed when the application says it is A's."""
    tracker = Tracked(collection_url)
    forge = _Forge(tracker, owner, attacker, owner_id)
    return tracker.owned_by(
        ProofTest(
            test_id,
            "Mass Assignment: client-controlled owner field",
            "CWE-915",
            "high",
            template or collection_url,
            forge.baseline,
            forge.control,
            forge.attack,
            description=f"An object created by another user was stored as owned by user {owner_id}.",
        )
    )
