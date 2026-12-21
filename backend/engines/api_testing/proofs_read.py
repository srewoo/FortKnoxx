"""Read-side access proofs (task 2.2 retrofit of ``multi_role_probe``; base of FK-BL001…).

Oracle for both proofs: the response is a real success AND its owner field
names the victim, not the requester. Owner fields come from the object
itself, so a public resource (no owner) can never pass.
"""

from __future__ import annotations

import secrets
from urllib.parse import urljoin

from engines.api_testing.actions import act
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success
from engines.specialized.multi_role_probe import _owner_of


def owned_by(resp, owner_id: str | None, requester_id: str | None) -> Verdict:
    """Passes when ``resp`` returns an object owned by ``owner_id`` that is not the requester's."""
    owner = _owner_of(resp.text) if is_real_success(resp) else None
    passed = owner is not None and (owner_id is None or owner == str(owner_id)) and owner != requester_id
    return Verdict(passed, "read_back", f"owner={owner} requester={requester_id}")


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
        return Run([step], ok=owned_by(resp, owner_id, None).passed)

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", url)
        return Run([step], verdict=owned_by(resp, owner_id, None))

    async def attack() -> Run:
        resp, step = await act("attack", attacker, "GET", url)
        return Run([step], verdict=owned_by(resp, owner_id, attacker_id))

    return ProofTest(
        test_id, "Broken Object Level Authorization (read)", "CWE-639", "high", template or url,
        baseline, control, attack,
        description=f"User {attacker_id} read an object owned by user {owner_id}; anonymous access is denied, "
                    "so the endpoint authenticates but does not check ownership.",
    )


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
        return Run([step], ok=owned_by(resp, owner_id, None).passed)

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", random_url)
        return Run([step], verdict=owned_by(resp, None, None))

    async def attack() -> Run:
        resp, step = await act("attack", anon, "GET", url)
        return Run([step], verdict=owned_by(resp, owner_id, None))

    return ProofTest(
        test_id, "Unauthenticated Access to User-Owned Data", "CWE-306", "high", template or url,
        baseline, control, attack,
        description=f"An anonymous request returned an object owned by user {owner_id}.",
    )
