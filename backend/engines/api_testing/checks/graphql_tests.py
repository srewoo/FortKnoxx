"""FK-GQL001..003 proof tests and the FK-GQL entry points (task 4.6).

* FK-GQL001  alias / batch amplification without caps
* FK-GQL002  query depth limit missing
* FK-GQL003  field suggestions leak the schema while introspection is off
* FK-GQL004  node(id:) / nested-object authorisation: ``gql_authz.py``

Overlap with ``engines/specialized/graphql_ws_scanner.py``: that scanner only
checks that introspection is on and that a 3-item batch array is accepted.
These tests add the alias vector, a 100-operation cap check, depth, the
suggestion leak and authorisation, each behind baseline/control/attack.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass

from engines.api_testing.checks.gql_authz import AuthzProbe, authz_proofs
from engines.api_testing.checks.gql_common import (
    MAX_N,
    error_messages,
    has_data,
    introspection_rejected,
    parse,
    post,
    query_body,
)
from engines.api_testing.checks.gql_schema import DepthSpec, discover_depth_spec
from engines.api_testing.identities import IdentitySession
from engines.api_testing.ledger import attack_context
from engines.api_testing.login_gate import run_signed_in
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.proof import ProofResult, ProofTest, Run, Verdict, run_proof, timing_oracle

logger = logging.getLogger(__name__)

ALIAS_PREFIX = "fk"
DEPTH_SHALLOW, DEPTH_DEEP = 3, 15
DEFAULT_FIELD_HINTS = ("user", "users", "me", "viewer", "order", "orders", "product", "products", "account",
                       "profile", "customer", "items")
_SUGGEST = re.compile(r"did you mean\s+(.*)", re.IGNORECASE)
_QUOTED = re.compile(r"[\"'`](\w+)[\"'`]")
REQUIRES_APPROVAL_IN_PRODUCTION = frozenset({"FK-GQL001"})


@dataclass
class GqlProofTest(ProofTest):
    """A ``ProofTest`` that says whether a ``production`` target needs an approval first."""

    requires_approval_in_production: bool = False


def alias_query(n: int, field: str = "__typename") -> str:
    return "{ " + " ".join(f"{ALIAS_PREFIX}{i}: {field}" for i in range(min(n, MAX_N))) + " }"


def batch_body(n: int, field: str = "__typename") -> list[dict[str, str]]:
    return [query_body(f"{{ {field} }}") for _ in range(min(n, MAX_N))]


def amplification_verdict(resp, n: int, mode: str) -> Verdict:
    """Passes when all ``n`` aliases / batch items were executed with no error."""
    doc = parse(resp)
    if mode == "alias":
        data = doc.get("data") if isinstance(doc, dict) else None
        done = sum(1 for k in data if k.startswith(ALIAS_PREFIX)) if isinstance(data, dict) else 0
        done = 0 if error_messages(doc) else done
    else:
        done = sum(1 for item in doc if has_data(item) and not error_messages(item)) if isinstance(doc, list) else 0
    return Verdict(done >= n, "count", f"{mode}: executed {done}/{n}")


def _rate(label: str, resp) -> str:
    return f"{label}={resp.status_code if resp is not None else 'no response'}"


def amplification_proof(url: str, *, session: IdentitySession, n: int = MAX_N,
                        cheap_field: str = "__typename") -> GqlProofTest:
    n = min(n, MAX_N)
    base_times: list[float] = []
    atk_times: list[float] = []

    async def baseline() -> Run:
        with attack_context("graphql"):
            resp, step, t = await post("baseline-alias-1", session, url, query_body(alias_query(1, cheap_field)))
        base_times.append(t)
        return Run([step], ok=amplification_verdict(resp, 1, "alias").passed)

    async def control() -> Run:  # N=1 batch: the oracle (needs n executions) must fail on it
        with attack_context("graphql"):
            resp, step, t = await post("control-batch-1", session, url, batch_body(1, cheap_field))
        base_times.append(t)
        return Run([step], verdict=amplification_verdict(resp, n, "batch"))

    async def attack() -> Run:
        steps, verdicts = [], []
        with attack_context("graphql"):
            for mode, size in (("alias", 10), ("alias", n), ("batch", 10), ("batch", n)):
                body = query_body(alias_query(size, cheap_field)) if mode == "alias" else batch_body(size, cheap_field)
                resp, step, t = await post(f"attack-{mode}-{size}", session, url, body)
                steps.append(step)
                if size == n:
                    verdicts.append(amplification_verdict(resp, n, mode))
                    atk_times.append(t)
        passed = [v for v in verdicts if v.passed]
        timing = timing_oracle(base_times, atk_times[-2:])
        detail = "; ".join(v.detail for v in verdicts) + f"; timing (supporting only): {timing.detail}"
        return Run(steps, verdict=Verdict(bool(passed), "count", detail))

    return GqlProofTest(
        "FK-GQL001", "GraphQL alias / batching amplification without caps", "CWE-770", "medium", url,
        baseline, control, attack, repeats=2, requires_approval_in_production=True,
        description=f"{n} aliased fields in one query or {n} operations in one JSON array were all executed with "
                    "no error; a single request can therefore amplify work (rate-limit and brute-force bypass).",
    )


def depth_executed(resp, spec: DepthSpec) -> Verdict:
    doc = parse(resp)
    ok = isinstance(doc, dict) and isinstance(doc.get("data"), dict) and spec.root_field in doc["data"] \
        and not error_messages(doc)
    return Verdict(bool(ok), "signature", "depth query executed" if ok else "; ".join(error_messages(doc))[:120])


def depth_proof(url: str, *, session: IdentitySession, spec: DepthSpec) -> GqlProofTest:
    bogus = DepthSpec("fk_nonexistent_field", spec.cycle_fields)

    async def baseline() -> Run:
        with attack_context("graphql"):
            resp, step, _ = await post(f"baseline-depth-{DEPTH_SHALLOW}", session, url,
                                       query_body(spec.query(DEPTH_SHALLOW)))
        return Run([step], ok=depth_executed(resp, spec).passed)

    async def control() -> Run:  # same depth, invalid root field: a validating server must reject it
        with attack_context("graphql"):
            resp, step, _ = await post(f"control-depth-{DEPTH_DEEP}-invalid", session, url,
                                       query_body(bogus.query(DEPTH_DEEP)))
        return Run([step], verdict=depth_executed(resp, spec))

    async def attack() -> Run:
        with attack_context("graphql"):
            resp, step, _ = await post(f"attack-depth-{DEPTH_DEEP}", session, url,
                                       query_body(spec.query(DEPTH_DEEP)))
        return Run([step], verdict=depth_executed(resp, spec))

    return GqlProofTest(
        "FK-GQL002", "GraphQL query depth limit missing", "CWE-770", "medium", url, baseline, control, attack,
        description=f"A self-referential query nested {DEPTH_DEEP} levels deep ({spec.root_field} -> "
                    f"{' -> '.join(spec.cycle_fields)}) executed without a depth or complexity error.",
    )


def suggestions_in(resp) -> list[str]:
    """Field names offered by a ``Did you mean ...`` error message."""
    names: list[str] = []
    for msg in error_messages(parse(resp)):
        found = _SUGGEST.search(msg)
        if found:
            names += _QUOTED.findall(found.group(1))
    return names


def suggestion_proof(url: str, *, session: IdentitySession,
                     field_hints: Sequence[str] = DEFAULT_FIELD_HINTS) -> GqlProofTest:
    def probe(name: str) -> dict[str, str]:
        return query_body(f"{{ {name} }}")

    async def baseline() -> Run:  # only meaningful when introspection is refused
        with attack_context("graphql"):
            resp, step, _ = await post("baseline-introspection", session, url,
                                       query_body("{ __schema { queryType { name } } }"))
        return Run([step], ok=introspection_rejected(resp))

    async def control() -> Run:  # a name close to nothing: no suggestion may be offered
        with attack_context("graphql"):
            resp, step, _ = await post("control-gibberish", session, url, probe("zqxjkvwpy"))
        return Run([step], verdict=Verdict(bool(suggestions_in(resp)), "signature", "suggestions on gibberish"))

    async def attack() -> Run:
        steps = []
        with attack_context("graphql"):
            for hint in field_hints:
                resp, step, _ = await post(f"attack-near-miss-{hint}", session, url, probe(f"{hint}x"))
                steps.append(step)
                for real in suggestions_in(resp):
                    check, cstep, _ = await post(f"verify-{real}", session, url, probe(real))
                    steps.append(cstep)
                    if not any("cannot query field" in m.lower() for m in error_messages(parse(check))):
                        return Run(steps, verdict=Verdict(True, "signature", f'"Did you mean" revealed field {real}'))
        return Run(steps, verdict=Verdict(False, "signature", "no field suggestion returned"))

    return GqlProofTest(
        "FK-GQL003", "GraphQL field suggestions leak the schema with introspection disabled", "CWE-200", "low",
        url, baseline, control, attack,
        description="Introspection is refused, but an unknown field name returns 'Did you mean ...' with real "
                    "field names, so the schema can be reconstructed without introspection.",
    )


async def build_graphql_tests(
    url: str, *, a: IdentitySession, b: IdentitySession | None = None, anon: IdentitySession | None = None,
    depth_spec: DepthSpec | None = None, field_hints: Sequence[str] = DEFAULT_FIELD_HINTS,
    authz_probes: Sequence[AuthzProbe] = (), n: int = MAX_N,
) -> list[ProofTest]:
    """All applicable FK-GQL tests for ``url``; the depth test needs introspection or an operator ``depth_spec``."""
    tests: list[ProofTest] = [amplification_proof(url, session=a, n=n)]
    spec = depth_spec
    if spec is None:
        with attack_context("graphql"):
            try:
                spec, _ = await discover_depth_spec(a, url)
            except SessionUnavailable as exc:  # the tests below are then listed as skipped, with the reason
                logger.warning("GraphQL schema of %s not read: %s", url, exc)
    if spec is not None:
        tests.append(depth_proof(url, session=a, spec=spec))
    tests.append(suggestion_proof(url, session=a, field_hints=field_hints))
    if b is not None and anon is not None:
        tests += authz_proofs(url, owner=a, attacker=b, anon=anon, probes=authz_probes)
    return tests


async def run_graphql_tests(
    url: str, *, a: IdentitySession, b: IdentitySession | None = None, anon: IdentitySession | None = None,
    allow_production_burst: bool = False, is_production: bool = False, **kwargs,
) -> list[ProofResult]:
    """Build and run the tests; FK-GQL001 is dropped on production unless ``allow_production_burst`` (approval)."""
    results = []
    for test in await build_graphql_tests(url, a=a, b=b, anon=anon, **kwargs):
        gated = getattr(test, "requires_approval_in_production", False)
        if gated and is_production and not allow_production_burst:
            continue
        results.append(await run_signed_in(test, run_proof))
    return results
