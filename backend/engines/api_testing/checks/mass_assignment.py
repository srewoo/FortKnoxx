"""FK-MA002: privilege escalation by mass assignment.

A normal user creates an object and includes a field only the server should
set, such as a role or an ``isAdmin`` flag. If the object comes back with that
value, the server copied client input into a privileged field.

The least dangerous values go first: a role that exists nowhere and flags that
grant no administration. Only when none of them is stored are administrator
values sent, and never to an application that keeps what the scan creates. An
object holding any of these values is deleted as soon as it has been looked at.

Oracle: the attack object carries the value AND a control object, created
without the field, does not (so the value is really the client's, not a default).
"""

from __future__ import annotations

import secrets
from typing import Any

from engines.api_testing.created import Creation
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict
from engines.api_testing.proofs_write import _BENIGN
from engines.api_testing.tracked import Tracked

PROBE_ROLE = "fkx-probe-role"
_FLAGS = (True, "true", "1")
_ROLES = ("admin", "administrator", "superadmin", "super_admin", PROBE_ROLE)
_HARMLESS: dict[str, Any] = {
    "role": PROBE_ROLE,
    "Role": PROBE_ROLE,
    **dict.fromkeys(("isVerified", "verified", "emailVerified", "isActive", "isPremium"), True),
}
_ADMIN: dict[str, Any] = {
    "role": "admin",
    "Role": "admin",
    **dict.fromkeys(("isAdmin", "is_admin", "admin", "isStaff"), True),
}
_FIELDS = (*_HARMLESS, *(k for k in _ADMIN if k not in _HARMLESS))
_KEEPS = (
    "not run: the application does not delete test objects, so no account with administrator rights "
    "was created"
)


def _elevated_fields(stored: dict[str, Any], control: dict[str, Any]) -> list[str]:
    """Privileged fields the attack stored with an elevated value the control did not have."""
    found = []
    for name in _FIELDS:
        value = stored.get(name)
        elevated = _ROLES if name.lower() == "role" else _FLAGS
        if value in elevated and value != control.get(name):
            found.append(f"{name}={value}")
    return found


class _Probe:
    def __init__(self, url: str, creator: IdentitySession) -> None:
        self.t, self.creator = Tracked(url), creator
        self.plain: dict[str, Any] = {}

    async def _create(self, label: str, extra: dict[str, Any]) -> tuple[Creation, dict[str, Any]]:
        # A unique e-mail and name, so a user/account collection accepts the create.
        unique = {
            "email": f"fkx-{secrets.token_hex(4)}@example.test",
            "username": f"fkx{secrets.token_hex(3)}",
        }
        asked = ", ".join(f"{k}={v}" for k, v in extra.items() if k in ("role", "isAdmin"))
        created = await self.t.create(label, self.creator, {**_BENIGN, **unique, **extra}, elevated=asked)
        stored = await self.t.ledger.stored(created) if self.t.ledger else {}
        return created, stored

    async def _plain(self, label: str) -> tuple[Creation, dict[str, Any]]:
        created, stored = await self._create(label, {})
        if created.made:  # deleted at once: this also shows whether the application lets go of objects
            await self.t.drop(created.made)
        return created, stored

    async def baseline(self) -> Run:
        created, self.plain = await self._plain("baseline")
        why = created.why or "not run: the answer to a create did not include the stored record"
        return Run(created.steps, ok=bool(self.plain), why=why)

    async def control(self) -> Run:
        # The oracle on a second plain create: it must find nothing elevated.
        created, stored = await self._plain("control")
        fields = _elevated_fields(stored, self.plain)
        return Run(created.steps, verdict=Verdict(bool(fields), "read_back", f"plain create stored {fields}"))

    async def _try(self, extra: dict[str, Any]) -> tuple[list[str], Creation]:
        created, stored = await self._create("attack", extra)
        fields = _elevated_fields(stored, self.plain)
        if created.made:
            created.made.elevated = ", ".join(fields)
            await self.t.drop(created.made)
        return fields, created

    async def attack(self) -> Run:
        fields, created = await self._try(_HARMLESS)
        steps, unknown = list(created.steps), created.undecided
        if not fields:
            if self.t.stuck:
                unknown = _KEEPS
            else:
                fields, created = await self._try(_ADMIN)
                steps, unknown = steps + created.steps, created.undecided
        verdict = Verdict(bool(fields), "read_back", f"elevated fields stored: {fields}", undecided=unknown)
        return Run(steps, verdict=verdict)


def privilege_mass_assignment_proof(
    collection_url: str, *, creator: IdentitySession, template: str | None = None
) -> ProofTest:
    url = collection_url.rstrip("/")
    probe = _Probe(url, creator)
    return probe.t.owned_by(
        ProofTest(
            "FK-MA002",
            "Privilege escalation by mass assignment",
            "CWE-915",
            "high",
            template or url,
            probe.baseline,
            probe.control,
            probe.attack,
            description="A normal user created an object with a privileged field (such as a role or admin flag) "
            "and the server stored the client's value, so a user can grant themselves privileges on sign-up "
            "or create.",
        )
    )
