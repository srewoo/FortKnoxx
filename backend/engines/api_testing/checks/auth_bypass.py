"""Auth-bypass checks with stable IDs (task 3.5).

The cryptographic probes (``alg=none`` acceptance, weak-key signing) already
live in ``engines.specialized.jwt_probe``; this module gives their findings
stable FK-AB ids and adds the two checks that are *not* signature forgery:

* **FK-AB006 post-logout token replay** — a bearer token still works after
  the session is logged out. Pure replay, no token manipulation.
* **FK-AB001** is covered by Schemathesis ``ignored_auth`` (PRD §9.3).

``crit``-header acceptance (an unknown ``crit`` value accepted) needs a valid
re-signature, so it is only reachable once a signing bypass is proven; it is
deferred to the jwt_probe layer rather than reimplemented here.
"""

from __future__ import annotations

from typing import Any

from engines.api_testing.actions import act
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success

# jwt_probe finding title → stable id (relabel, no behaviour change).
JWT_PROBE_IDS: dict[str, tuple[str, str]] = {
    "JWT Signature Not Verified (alg=none)": ("FK-AB002", "Token signature not verified (alg=none accepted)"),
    "JWT Weak Signing Key": ("FK-AB003", "Token signed with a guessable key"),
}


def relabel_jwt_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach FK-AB ids to jwt_probe findings so triage history is stable."""
    for finding in findings:
        mapped = JWT_PROBE_IDS.get(str(finding.get("title", "")))
        if mapped:
            finding["test_id"] = finding["rule_id"] = mapped[0]
    return findings


def post_logout_replay_test(protected_url: str, logout_url: str, session: IdentitySession,
                            anon: IdentitySession) -> ProofTest:
    """FK-AB006: the same token is replayed after logout and still works.

    baseline — the token reads a protected resource (must succeed).
    control  — anonymous on the same resource must fail (proves the oracle
               does not pass on just any 200).
    attack   — log out with the token, then replay it; a real success means
               the session was not invalidated server-side.
    """
    async def baseline() -> Run:
        resp, step = await act("baseline", session, "GET", protected_url)
        return Run([step], ok=is_real_success(resp))

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", protected_url)
        return Run([step], verdict=Verdict(is_real_success(resp), "replay", "anonymous accepted"))

    async def attack() -> Run:
        _, logout_step = await act("setup", session, "POST", logout_url)
        resp, step = await act("attack", session, "GET", protected_url)
        return Run([logout_step, step],
                   verdict=Verdict(is_real_success(resp), "replay", "token still valid after logout"))

    return ProofTest("FK-AB006", "Session not invalidated on logout (token replay)", "CWE-613", "medium",
                     protected_url, baseline, control, attack, repeats=1,
                     description="A bearer token kept working after the session was logged out; the server "
                                 "does not invalidate sessions, so a stolen token stays usable.")


def build_auth_bypass_tests(protected_url: str | None, logout_url: str | None,
                            session: IdentitySession, anon: IdentitySession) -> list[ProofTest]:
    """The non-crypto auth-bypass tests that have the endpoints they need."""
    if protected_url and logout_url:
        return [post_logout_replay_test(protected_url, logout_url, session, anon)]
    return []
