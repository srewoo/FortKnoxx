"""FK-MA002: privilege escalation by mass assignment.

A normal user creates an object and includes a field only the server should
set, such as ``role: admin`` or ``isAdmin: true``. If the object comes back
with that value, the server copied client input into a privileged field.

Oracle: the attack object carries the elevated value AND a control object,
created without the field, does not (so the value is really the client's, not
a default). Each created object is tracked and deleted.
"""

from __future__ import annotations

import secrets
from typing import Any

from engines.api_testing.actions import act
from engines.api_testing.context import _json, _unwrap
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success
from engines.api_testing.proofs_write import _BENIGN

# field -> (value to send, how to tell the stored value is the elevated one)
_ELEVATED: dict[str, tuple[Any, Any]] = {
    "role": ("admin", {"admin", "administrator", "superadmin", "super_admin"}),
    "Role": ("admin", {"admin", "administrator", "superadmin"}),
    "isAdmin": (True, {True, "true", "1"}),
    "is_admin": (True, {True, "true", "1"}),
    "admin": (True, {True, "true", "1"}),
    "isVerified": (True, {True, "true", "1"}),
    "verified": (True, {True, "true", "1"}),
    "emailVerified": (True, {True, "true", "1"}),
    "isActive": (True, {True, "true", "1"}),
    "isPremium": (True, {True, "true", "1"}),
    "isStaff": (True, {True, "true", "1"}),
}


def _stored(resp: Any) -> dict[str, Any]:
    doc = _unwrap(_json(resp.text)) if is_real_success(resp) else None
    return doc if isinstance(doc, dict) else {}


def _elevated_fields(stored: dict[str, Any], control: dict[str, Any]) -> list[str]:
    """Privileged fields the attack stored with an elevated value the control did not have."""
    found = []
    for field, (_sent, elevated) in _ELEVATED.items():
        value = stored.get(field)
        if value in elevated and value != control.get(field):
            found.append(f"{field}={value}")
    return found


def privilege_mass_assignment_proof(
    collection_url: str, *, creator: IdentitySession, template: str | None = None
) -> ProofTest:
    url = collection_url.rstrip("/")
    created: list[tuple[str, str]] = []
    state: dict[str, Any] = {}

    async def _create(label: str, elevated: bool) -> tuple[Any, Any]:
        extra = {f: v for f, (v, _) in _ELEVATED.items()} if elevated else {}
        # A unique e-mail and name, so a user/account collection accepts the create.
        unique = {
            "email": f"fkx-{secrets.token_hex(4)}@example.test",
            "username": f"fkx{secrets.token_hex(3)}",
        }
        resp, step = await act(label, creator, "POST", url, {**_BENIGN, **unique, **extra})
        stored = _stored(resp)
        if stored.get("id") not in (None, ""):
            created.append((str(stored["id"]), unique["email"]))
        return stored, step

    async def baseline() -> Run:
        stored, step = await _create("baseline", elevated=False)
        state["control"] = stored
        return Run([step], ok=bool(stored))

    async def control() -> Run:
        # The oracle on a second plain create: it must find nothing elevated.
        stored, step = await _create("control", elevated=False)
        fields = _elevated_fields(stored, state.get("control", {}))
        return Run([step], verdict=Verdict(bool(fields), "read_back", f"plain create stored {fields}"))

    async def attack() -> Run:
        stored, step = await _create("attack", elevated=True)
        fields = _elevated_fields(stored, state.get("control", {}))
        state["fields"] = fields
        return Run([step], verdict=Verdict(bool(fields), "read_back", f"elevated fields stored: {fields}"))

    async def cleanup() -> None:
        left = []
        for rid, email in created:
            resp, _ = await act("cleanup", creator, "DELETE", f"{url}/{rid}")
            if resp is None or resp.status_code not in (200, 202, 204, 404):
                left.append(f"{rid} ({email})")
        if left:  # privileged accounts must not stay behind unnoticed
            test.description += f" The application refused to delete what this test created. Please remove: {', '.join(left)}."

    test = ProofTest(
        "FK-MA002",
        "Privilege escalation by mass assignment",
        "CWE-915",
        "high",
        template or url,
        baseline,
        control,
        attack,
        cleanup=cleanup,
        description="A normal user created an object with a privileged field (such as a role or admin flag) and the "
        "server stored the client's value, so a user can grant themselves privileges on sign-up or create.",
    )
    return test
