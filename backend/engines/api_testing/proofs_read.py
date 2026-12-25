"""Read-side access proofs (task 2.2 retrofit of ``multi_role_probe``; base of FK-BL001…).

Oracle for both proofs: the response is a real success AND its owner field
names the victim, not the requester. Owner fields come from the object
itself, so a public resource (no owner) can never pass. An owner field alone
does not make an object private (a post names its author), so a read is
``confirmed`` only when the listing next to it shows the object to its owner and
not to the other reader.
"""

from __future__ import annotations

import secrets
from urllib.parse import urljoin

from engines.api_testing.actions import act
from engines.api_testing.context import _id_of, _json, _owner_value, _unwrap
from engines.api_testing.evidence import Step
from engines.api_testing.identities import IdentitySession
from engines.api_testing.privacy import marked_private, marked_public
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success

_UNPROVEN_PRIVACY = (
    "nothing shows this object is private to its owner: no listing holds it for the owner and not for the reader."
)

def owned_by(resp, owner_id: str | None, requester_id: str | None) -> Verdict:
    """Passes when ``resp`` returns an object owned by ``owner_id`` that is not the requester's."""
    if resp is None or resp.status_code >= 500:
        why = f"the request failed (HTTP {getattr(resp, 'status_code', None)}), so nothing was learned"
        return Verdict(False, "read_back", why, undecided=why)
    if not is_real_success(resp):
        return Verdict(False, "read_back", f"HTTP {resp.status_code}")
    doc = _unwrap(_json(resp.text))
    owner = _owner_value(doc) if isinstance(doc, dict) else None
    passed = owner is not None and (owner_id is None or owner == str(owner_id)) and owner != requester_id
    unknown = ""
    if owner is None and resp.text.strip() not in ("", "null", "{}", "[]"):
        unknown = "the response names no owner, so it cannot be told whose data it is"
    return Verdict(passed, "read_back", f"owner={owner} requester={requester_id}", undecided=unknown)


async def _listed(session: IdentitySession, url: str) -> tuple[set[str] | None, Step]:
    resp, step = await act("baseline", session, "GET", url)
    doc = _unwrap(_json(resp.text)) if is_real_success(resp) else None
    if not isinstance(doc, list):
        return None, step
    return {rid for o in doc if isinstance(o, dict) and (rid := _id_of(o))}, step


async def _is_private(url: str, owner: IdentitySession, other: IdentitySession, body: str) -> tuple[bool, list[Step]]:
    """Privacy as the application shows it: the listing next to the item, for its owner and for ``other``."""
    collection, _, rid = url.rpartition("/")
    theirs, two = await _listed(other, collection)
    if marked_public(_unwrap(_json(body))) or (theirs is not None and rid in theirs):
        return False, [two]
    if marked_private(_unwrap(_json(body))):
        return True, [two]
    mine, one = await _listed(owner, collection)
    # A visitor who may not list at all is not offered the object; a signed-in reader must have been listed.
    withheld = theirs is not None or other.is_anonymous
    return withheld and mine is not None and rid in mine, [two, one]


def cross_user_read_proof(
    url: str, *, owner: IdentitySession, attacker: IdentitySession, anon: IdentitySession,
    owner_id: str, attacker_id: str | None, test_id: str = "FK-BL001", template: str | None = None,
) -> ProofTest:
    """BOLA read: ``attacker`` reads ``owner``'s object at ``url``.

    Control: the anonymous request for the same object must fail the oracle
    (if anonymous can read it, it is an unauthenticated-access issue, proven
    separately, not a cross-user one).
    """
    async def baseline() -> Run:
        resp, step = await act("baseline", owner, "GET", url)
        if not owned_by(resp, owner_id, None).passed:
            return Run([step], ok=False)
        private, steps = await _is_private(url, owner, attacker, resp.text)
        if private:
            test.max_outcome, test.cap_reason = "confirmed", ""
        return Run([step, *steps])

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", url)
        return Run([step], verdict=owned_by(resp, owner_id, None))

    async def attack() -> Run:
        resp, step = await act("attack", attacker, "GET", url)
        return Run([step], verdict=owned_by(resp, owner_id, attacker_id))

    test = ProofTest(
        test_id, "Broken Object Level Authorization (read)", "CWE-639", "high", template or url,
        baseline, control, attack,
        description=f"User {attacker_id} read an object owned by user {owner_id}; anonymous access is denied, "
                    "so the endpoint authenticates but does not check ownership.",
        max_outcome="likely", cap_reason=_UNPROVEN_PRIVACY,
    )  # fmt: skip
    return test


def unauthenticated_read_proof(
    url: str, *, owner: IdentitySession, anon: IdentitySession, base_url: str,
    owner_id: str | None, test_id: str = "FK-BL011", template: str | None = None,
) -> ProofTest:
    """Unauthenticated read of a user-owned object.

    Control: anonymous GET of a random path on the same app. SPAs answer any
    path with ``200 index.html``; that must not satisfy the oracle.
    """
    random_url = urljoin(base_url.rstrip("/") + "/", f"api/fortknoxx-{secrets.token_hex(6)}")

    async def baseline() -> Run:
        resp, step = await act("baseline", owner, "GET", url)
        if not owned_by(resp, owner_id, None).passed:
            return Run([step], ok=False)
        private, steps = await _is_private(url, owner, anon, resp.text)
        if private:
            test.max_outcome, test.cap_reason = "confirmed", ""
        return Run([step, *steps])

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", random_url)
        return Run([step], verdict=owned_by(resp, None, None))

    async def attack() -> Run:
        resp, step = await act("attack", anon, "GET", url)
        return Run([step], verdict=owned_by(resp, owner_id, None))

    test = ProofTest(
        test_id, "Unauthenticated Access to User-Owned Data", "CWE-306", "high", template or url,
        baseline, control, attack,
        description=f"An anonymous request returned an object owned by user {owner_id}.",
        max_outcome="likely", cap_reason=_UNPROVEN_PRIVACY,
    )  # fmt: skip
    return test
