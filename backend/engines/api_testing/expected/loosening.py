"""What a change to the declaration newly lets through. Any such change needs a second person."""

from __future__ import annotations

from engines.api_testing.expected.decide import Actor, decide
from engines.api_testing.expected.model import AccessPolicy

_REACH = {"none": 0, "same_tenant": 1, "all_tenants": 2}
_LOOSER = {("deny", "allow"), ("deny", "unknown"), ("unknown", "allow")}
_WHO = {
    "anonymous": "visitors who are not signed in",
    "same_tenant": "other users",
    "other_tenant": "users of another tenant",
}


def _actors(policy: AccessPolicy, role: str) -> list[tuple[str, Actor, Actor | None]]:
    owner = Actor("__owner__", "a", "owner")
    return [
        # The owner reaching their own object is never what an access test reports, so it is not compared.
        ("anonymous", Actor("anonymous"), owner),
        ("same_tenant", Actor(role, "a", "me"), owner),
        ("other_tenant", Actor(role, "b", "me"), owner),
    ]


def _roles(*policies: AccessPolicy) -> list[str]:
    return sorted({r.name for p in policies for r in p.roles} | {"__undeclared__"})


def _route_changes(old: AccessPolicy, new: AccessPolicy) -> list[str]:
    out: list[str] = []
    multi = "multi" in (old.tenancy, new.tenancy)
    targets = {(r.method, r.path) for p in (old, new) for r in p.rules}
    targets |= {(m, "/__unlisted__/{id}") for m in ("GET", "POST", "PUT", "PATCH", "DELETE")}
    for method, path in sorted(targets):
        where = "every route without a rule" if path.startswith("/__unlisted__") else f"{method} {path}"
        for role in _roles(old, new):
            for relation, actor, owner in _actors(new, role):
                if relation == "other_tenant" and not multi:
                    continue
                before = decide(old, method, path, actor, owner).expected
                after = decide(new, method, path, actor, owner).expected
                if (before, after) in _LOOSER:
                    who = _WHO[relation] + (
                        "" if role == "__undeclared__" or relation == "anonymous" else f" with role {role}"
                    )
                    verb = "may now reach" if after == "allow" else "are no longer expected to be refused at"
                    line = f"{who[0].upper()}{who[1:]} {verb} {where}"
                    if line not in out:
                        out.append(line)
    return out


def loosens(old: AccessPolicy | None, new: AccessPolicy) -> list[str]:
    """Plain sentences, one per thing ``new`` permits that ``old`` did not. Empty: nothing got looser."""
    old = old or AccessPolicy()
    out = _route_changes(old, new)
    shared = {r.key: r.shared_when for r in old.rules}
    for rule in new.rules:
        if rule.shared_when and rule.shared_when != shared.get(rule.key):
            out.append(
                f"{rule.label} is now shared when {rule.shared_when.field} = {rule.shared_when.equals!r}"
            )
    for role in new.roles:
        before = old.role(role.name)
        if _REACH[role.any_object] > _REACH[before.any_object if before else "none"]:
            out.append(
                f"Role {role.name} may now read other users' objects ({role.any_object.replace('_', ' ')})"
            )
        for parent in set(role.inherits) - set(before.inherits if before else ()):
            out.append(f"Role {role.name} now inherits everything role {parent} may do")
    if old.tenancy == "multi" and new.tenancy == "single":
        out.append("Tenants are no longer kept apart: every user counts as being in one tenant")
    return out
