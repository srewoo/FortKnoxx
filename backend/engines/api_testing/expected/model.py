"""The declaration document. Strict: an unknown key or a rule that cannot be applied is refused."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from services.api_catalog import normalise

Audience = Literal["public", "signed_in", "tenant", "owner", "roles", "unspecified"]
Method = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
ROLE_NAME = r"^[a-z0-9_-]{1,40}$"
_PATH = re.compile(r"^/[A-Za-z0-9_\-./{}~:@%+]*(?:/\*\*)?$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Role(_Strict):
    name: str = Field(pattern=ROLE_NAME)
    inherits: list[str] = Field(default_factory=list, max_length=20)
    # May READ other users' objects. Never grants a write or a function.
    any_object: Literal["none", "same_tenant", "all_tenants"] = "none"


class SharedWhen(_Strict):
    field: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    equals: str | int | bool


class Rule(_Strict):
    method: Method
    path: str = Field(min_length=1, max_length=300)
    audience: Audience
    roles: list[str] = Field(default_factory=list, max_length=20)
    role_overrides: dict[str, Literal["allow", "deny"]] = Field(default_factory=dict)
    shared_when: SharedWhen | None = None
    note: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _applies(self) -> Rule:
        if not _PATH.match(self.path) or "**" in self.path.removesuffix("/**"):
            raise ValueError("a path starts with / and may end in /** (nowhere else)")
        if (self.audience == "roles") != bool(self.roles):
            raise ValueError("roles are listed exactly when the audience is 'roles'")
        if self.shared_when and self.method != "GET":
            raise ValueError("shared_when applies to GET only")
        return self

    @property
    def key(self) -> tuple[str, str]:
        return self.method, normalise(self.path)

    @property
    def label(self) -> str:
        return f"{self.method} {self.path}"


class AccessPolicy(_Strict):
    version: Literal[1] = 1
    tenancy: Literal["single", "multi"] = "single"
    # What an unlisted route means. Never permissive: a missing rule must not excuse an access.
    default_audience: Literal["unspecified", "owner", "tenant"] = "unspecified"
    roles: list[Role] = Field(default_factory=list, max_length=20)
    rules: list[Rule] = Field(default_factory=list, max_length=1000)

    @model_validator(mode="after")
    def _consistent(self) -> AccessPolicy:
        names = [r.name for r in self.roles]
        if "anonymous" in names:
            raise ValueError("'anonymous' is built in and cannot be declared")
        if len(set(names)) != len(names):
            raise ValueError("a role is declared twice")
        known = set(names)
        for role in self.roles:
            if unknown := set(role.inherits) - known:
                raise ValueError(f"role {role.name} inherits unknown role(s): {sorted(unknown)}")
        for name in names:
            self.distances(name)  # raises on a cycle
        keys = [r.key for r in self.rules]
        if len(set(keys)) != len(keys):
            raise ValueError("two rules name the same method and path")
        for rule in self.rules:
            if unknown := (set(rule.roles) | set(rule.role_overrides)) - known:
                raise ValueError(f"{rule.label} names unknown role(s): {sorted(unknown)}")
        return self

    def role(self, name: str) -> Role | None:
        return next((r for r in self.roles if r.name == name), None)

    def distances(self, name: str) -> dict[str, int]:
        """The role and every role it inherits, with how many steps away each is."""
        out: dict[str, int] = {}
        trail: list[str] = []

        def walk(current: str, depth: int) -> None:
            if current in trail:
                raise ValueError(f"roles inherit in a circle: {' > '.join([*trail, current])}")
            role = self.role(current)
            if role is None:
                return
            out[current] = min(depth, out.get(current, depth))
            trail.append(current)
            for parent in role.inherits:
                walk(parent, depth + 1)
            trail.pop()

        walk(name, 0)
        return out
