"""FK-BL013: a value that should be rejected is accepted and stored.

A user creates an object with a value that has a business meaning but no sensible
bound, such as a negative quantity or price, or a zero rating. If the object comes
back holding that value, the server does not check it. Each created object is deleted.

Oracle: the attack value is stored, AND a control object with a normal value stores
that one, so the field is really the client's and not a default the server sets.
"""

from __future__ import annotations

import secrets
from typing import Any

from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict
from engines.api_testing.proofs_write import _BENIGN
from engines.api_testing.tracked import Tracked

# field -> (a value that should be refused, a normal value for the control).
# Money and counts should not go negative; a rating should be within its stars.
_TAMPERS: dict[str, tuple[Any, Any]] = {
    **dict.fromkeys(
        (
            "quantity",
            "qty",
            "amount",
            "count",
            "stock",
            "price",
            "cost",
            "total",
            "balance",
            "credit",
            "points",
            "discount",
            "weight",
            "age",
        ),
        (-1, 1),
    ),
    "rating": (0, 3),
    "stars": (0, 3),
}
_FIELDS = tuple(_TAMPERS)


def _numeric(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _accepted(stored: dict[str, Any], control: dict[str, Any]) -> list[str]:
    """Fields the attack stored at the refused value that the control stored at the normal one."""
    found = []
    for field, (bad, good) in _TAMPERS.items():
        attacked, normal = _numeric(stored.get(field)), _numeric(control.get(field))
        if attacked == bad and normal == good:
            found.append(f"{field}={stored.get(field)}")
    return found


def value_tampering_proof(
    collection_url: str, *, creator: IdentitySession, template: str | None = None
) -> ProofTest:
    url = collection_url.rstrip("/")
    t = Tracked(url)
    state: dict[str, Any] = {}

    async def _create(label: str, which: int) -> tuple[dict[str, Any], Any]:
        values = {f: _TAMPERS[f][which] for f in _TAMPERS}
        unique = {"email": f"fkx-{secrets.token_hex(4)}@example.test", "name": f"fkx-{secrets.token_hex(3)}"}
        created = await t.create(label, creator, {**_BENIGN, **unique, **values})
        stored = await t.ledger.stored(created) if t.ledger else {}
        return stored, created

    async def baseline() -> Run:
        stored, created = await _create("baseline", 1)  # the normal value
        state["control"] = stored
        why = created.why or "not run: the answer to a create did not include the stored record"
        return Run(created.steps, ok=bool(stored), why=why)

    async def control() -> Run:
        stored, created = await _create("control", 1)
        return Run(
            created.steps,
            verdict=Verdict(
                bool(_accepted(stored, state.get("control", {}))),
                "read_back",
                "the normal value is not a refused one",
            ),
        )

    async def attack() -> Run:
        stored, created = await _create("attack", 0)  # the value that should be refused
        fields = _accepted(stored, state.get("control", {}))
        detail = f"stored out-of-range values: {fields}"
        return Run(
            created.steps, verdict=Verdict(bool(fields), "read_back", detail, undecided=created.undecided)
        )

    return t.owned_by(
        ProofTest(
            "FK-BL013",
            "A value that should be rejected is accepted",
            "CWE-20",
            "medium",
            template or url,
            baseline,
            control,
            attack,
            method="POST",
            max_outcome="likely",
            description="An object was created with a value that should be refused, such as a negative quantity "
            "or price or a zero rating, and the server stored it. Decide whether this value is valid here.",
        )
    )
