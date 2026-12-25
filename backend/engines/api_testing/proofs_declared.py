"""A path the operator declared protected: does it give the signed-in user's data to anyone?"""

from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urljoin

from engines.api_testing.actions import act
from engines.api_testing.checks.read_oracle import View, leaves, make_view, refused, stable
from engines.api_testing.context import _json, _unwrap
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success


def _same_content(resp: Any, view: View) -> Verdict:
    if (early := refused(resp)) is not None:
        return early
    wanted = stable(view)
    got = leaves(_unwrap(_json(resp.text)))
    same = resp.text == view.text or (bool(wanted) and all(got.get(p) == v for p, v in wanted.items()))
    other = "" if same else "anyone gets an answer, but not the one the signed-in user gets"
    return Verdict(same, "read_back", "the signed-in user's data" if same else other, undecided=other)


def declared_anon_proof(
    url: str, *, owner: IdentitySession, anon: IdentitySession, base_url: str, template: str | None = None
) -> ProofTest:
    """Control: a random path, so an app that answers every path the same way proves nothing."""
    random_url = urljoin(base_url.rstrip("/") + "/", f"api/fortknoxx-{secrets.token_hex(6)}")
    state: dict[str, View] = {}

    async def baseline() -> Run:
        first, one = await act("baseline", owner, "GET", url)
        second, two = await act("baseline", owner, "GET", url)
        if not (is_real_success(first) and is_real_success(second)):
            return Run([one, two], ok=False)
        state["view"] = view = make_view(first.text, second.text, ())
        if not isinstance(view.doc, dict | list):
            test.max_outcome = "likely"
            test.cap_reason = (
                "this is a page, not data, and a page served to everyone may be public by design."
            )
        return Run([one, two])

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", random_url)
        return Run([step], verdict=_same_content(resp, state["view"]))

    async def attack() -> Run:
        resp, step = await act("attack", anon, "GET", url)
        return Run([step], verdict=_same_content(resp, state["view"]))

    test = ProofTest(
        "FK-BL011", "Unauthenticated Access to Protected Endpoint", "CWE-306", "high", template or url,
        baseline, control, attack,
        description="A request without login received the same data as a signed-in user.",
    )  # fmt: skip
    return test
