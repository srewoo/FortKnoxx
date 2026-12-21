"""FK-GQL004: node(id:) and nested-object authorisation over GraphQL (task 4.6).

An ``AuthzProbe`` is operator- or discovery-supplied (the field names are
app-specific). The oracle is a *read-back of A's secret*: the value A sees at
``secret_path`` in its own query shows up in B's response. Control: anonymous
sends the same attack query and must not see it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from engines.api_testing.checks.gql_common import dig, parse, post, query_body
from engines.api_testing.identities import IdentitySession
from engines.api_testing.ledger import attack_context
from engines.api_testing.proof import ProofTest, Run, Verdict


@dataclass(frozen=True)
class AuthzProbe:
    """One cross-identity read through GraphQL.

    ``owner_query`` runs as each identity and returns its own object: the
    ``id_path`` value is that object's (global) ID and ``secret_path`` a
    value only its owner may see (a canary A wrote, or an owner field).
    ``attack_query`` is sent as B with ``$ID`` replaced by A's ID and ``$BID``
    by B's own ID (for nested traversal from an object B may see);
    ``attack_secret_path`` is where A's secret would appear in that response.
    """

    name: str  # "node" | "nested"
    owner_query: str
    id_path: str
    secret_path: str
    attack_query: str
    attack_secret_path: str


def _first(values: list) -> str | None:
    return str(values[0]) if values else None


def leaked(resp, secret: str, path: str) -> Verdict:
    """Passes when A's ``secret`` appears at ``path`` (errors elsewhere in the response do not matter)."""
    hit = secret in {str(v) for v in dig(parse(resp), path)}
    return Verdict(hit, "read_back", "owner's secret present in response" if hit else "owner's secret absent")


def authz_proof(url: str, probe: AuthzProbe, *, owner: IdentitySession, attacker: IdentitySession,
                anon: IdentitySession) -> ProofTest:
    facts: dict[str, str | None] = {}

    def render(a_id: str | None, b_id: str | None) -> dict[str, str]:
        return query_body(probe.attack_query.replace("$BID", b_id or "").replace("$ID", a_id or ""))

    async def baseline() -> Run:  # A reads its own object; B's own secret must differ or the oracle is meaningless
        with attack_context("graphql"):
            ra, sa, _ = await post("baseline-owner", owner, url, query_body(probe.owner_query))
            rb, sb, _ = await post("baseline-attacker-own", attacker, url, query_body(probe.owner_query))
        facts.update(a_id=_first(dig(parse(ra), probe.id_path)), secret=_first(dig(parse(ra), probe.secret_path)),
                     b_id=_first(dig(parse(rb), probe.id_path)), b_secret=_first(dig(parse(rb), probe.secret_path)))
        ok = bool(facts["a_id"] and facts["secret"]) and facts["secret"] != facts["b_secret"]
        return Run([sa, sb], ok=ok)

    async def control() -> Run:
        with attack_context("authz_read"):
            resp, step, _ = await post("control-anonymous", anon, url, render(facts["a_id"], facts["b_id"]))
        return Run([step], verdict=leaked(resp, facts["secret"] or "", probe.attack_secret_path))

    async def attack() -> Run:
        with attack_context("authz_read"):
            resp, step, _ = await post("attack", attacker, url, render(facts["a_id"], facts["b_id"]))
        return Run([step], verdict=leaked(resp, facts["secret"] or "", probe.attack_secret_path))

    return ProofTest(
        "FK-GQL004", f"GraphQL {probe.name} authorisation missing (cross-user read)", "CWE-639", "high",
        f"{url} [{probe.name}]", baseline, control, attack,
        description=f"User B read user A's data through GraphQL ({probe.name}); anonymous access is denied, so "
                    "authentication is enforced but object-level authorisation is not.",
    )


def authz_proofs(url: str, *, owner: IdentitySession, attacker: IdentitySession, anon: IdentitySession,
                 probes: Sequence[AuthzProbe]) -> list[ProofTest]:
    return [authz_proof(url, p, owner=owner, attacker=attacker, anon=anon) for p in probes]
