"""Should this actor be able to make this request? Pure: no I/O, no scan state."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from engines.api_testing.expected.model import AccessPolicy, Rule
from services.api_catalog import normalise

Expected = Literal["allow", "deny", "unknown"]
Relation = Literal["anonymous", "self", "same_tenant", "other_tenant", "unknown"]
ANONYMOUS = "anonymous"
_ABSENT = object()

# audience -> (anonymous, self, same_tenant, other_tenant)
_TABLE: dict[str, tuple[Expected, Expected, Expected, Expected]] = {
    "public": ("allow", "allow", "allow", "allow"),
    "signed_in": ("deny", "allow", "allow", "allow"),
    "tenant": ("deny", "allow", "allow", "deny"),
    "owner": ("deny", "allow", "deny", "deny"),
    "unspecified": ("unknown", "unknown", "unknown", "unknown"),
}
_COLUMN = {"anonymous": 0, "self": 1, "same_tenant": 2, "other_tenant": 3}


@dataclass(frozen=True)
class Actor:
    role: str
    tenant: str | None = None
    name: str = ""

    @property
    def anonymous(self) -> bool:
        return self.role == ANONYMOUS


@dataclass(frozen=True)
class Expectation:
    expected: Expected
    rule_key: str  # "GET /api/x/{id}", "default", or "none"
    why: str
    relation: Relation = "unknown"


def find_rule(policy: AccessPolicy, method: str, path: str) -> Rule | None:
    """Exact literal path, then the normalised template, then the longest ``/**`` prefix."""
    same = [r for r in policy.rules if r.method == method.upper()]
    for rule in same:
        if rule.path == path:
            return rule
    for rule in same:
        if "**" not in rule.path and _matches(rule.path, path):
            return rule
    prefixes = [r for r in same if r.path.endswith("/**") and _under(r.path[:-3], path)]
    return max(prefixes, key=lambda r: len(r.path), default=None)


def _matches(template: str, path: str) -> bool:
    wanted, got = normalise(template).split("/"), normalise(path).split("/")
    return len(wanted) == len(got) and all(w in ("{id}", g) for w, g in zip(wanted, got, strict=True))


def _under(prefix: str, path: str) -> bool:
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def relation_of(policy: AccessPolicy, actor: Actor, owner: Actor | None) -> Relation:
    if actor.anonymous:
        return "anonymous"
    if owner is None or owner == actor:
        return "self"
    if policy.tenancy == "single":
        return "same_tenant"
    if not actor.tenant or not owner.tenant:
        return "unknown"
    return "same_tenant" if actor.tenant == owner.tenant else "other_tenant"


def _override(policy: AccessPolicy, rule: Rule, actor: Actor) -> Expected | None:
    """The nearest role with an override wins; at the same distance a refusal beats a permission."""
    near = sorted(
        (distance, 0 if rule.role_overrides[name] == "deny" else 1, rule.role_overrides[name])
        for name, distance in policy.distances(actor.role).items()
        if name in rule.role_overrides
    )
    return near[0][2] if near else None  # type: ignore[return-value]


def _by_roles(policy: AccessPolicy, rule: Rule, actor: Actor, relation: Relation) -> Expected:
    if relation == "anonymous" or not set(rule.roles) & set(policy.distances(actor.role)):
        return "deny"
    if relation != "other_tenant":
        return "allow"
    reach = {policy.role(name).any_object for name in policy.distances(actor.role)}  # type: ignore[union-attr]
    return "allow" if "all_tenants" in reach else "deny"


def _reads_any(policy: AccessPolicy, actor: Actor, relation: Relation) -> bool:
    reach = {policy.role(name).any_object for name in policy.distances(actor.role)}  # type: ignore[union-attr]
    return "all_tenants" in reach or (relation == "same_tenant" and "same_tenant" in reach)


def decide(
    policy: AccessPolicy,
    method: str,
    path: str,
    actor: Actor,
    owner: Actor | None = None,
    facts: dict[str, Any] | None = None,
) -> Expectation:
    """``owner`` is whose object the request names; None for a request that names nobody's object."""
    method = method.upper()
    relation = relation_of(policy, actor, owner)
    rule = find_rule(policy, method, path)
    key = rule.label if rule else "default"
    audience = rule.audience if rule else policy.default_audience
    if relation == "unknown":
        return Expectation(
            "unknown", key, "a test user has no tenant, so their relation cannot be decided", relation
        )
    if rule and not actor.anonymous and (forced := _override(policy, rule, actor)):
        return Expectation(forced, key, f"role override for {actor.role}", relation)
    shared = rule.shared_when if rule else None
    if shared and facts is not None and facts.get(shared.field, _ABSENT) == shared.equals:
        audience = "tenant" if policy.tenancy == "multi" else "signed_in"
        why = f"shared when {shared.field} = {shared.equals!r}"
        return Expectation(_TABLE[audience][_COLUMN[relation]], key, why, relation)
    another = owner is not None and relation in ("same_tenant", "other_tenant")
    if method == "GET" and another and audience != "unspecified" and _reads_any(policy, actor, relation):
        return Expectation("allow", key, f"role {actor.role} may read other users' objects", relation)
    if audience == "roles" and rule:
        return Expectation(
            _by_roles(policy, rule, actor, relation), key, f"limited to {', '.join(rule.roles)}", relation
        )
    return Expectation(_TABLE[audience][_COLUMN[relation]], key, f"audience: {audience}", relation)
