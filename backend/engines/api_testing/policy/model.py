"""Records shared by the intended-policy extractor and the verdict join."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..routes.model import Route


@dataclass(frozen=True)
class Evidence:
    """One code location backing a policy claim."""

    file: str
    line: int
    snippet: str
    kind: str = "guard"  # guard | role | ownership | public | policy_file


@dataclass(frozen=True)
class CodeSpan:
    """A slice of source (comments already blanked, line count preserved)."""

    file: str
    start_line: int
    text: str
    raw: str


@dataclass(frozen=True)
class Handler:
    """Where a route's handler lives. ``spans`` is what the signal scan reads."""

    file: str
    line: int
    spans: tuple[CodeSpan, ...]


@dataclass(frozen=True)
class IntendedPolicy:
    """The access policy the code *declares* for one route.

    ``None`` means unknown: the handler could not be located, or the code is
    silent (policy may live in global middleware or a gateway).
    ``handler_found`` tells the two apart.
    """

    route: Route
    requires_auth: bool | None
    roles: tuple[str, ...]
    ownership_check: bool | None
    evidence: tuple[Evidence, ...] = ()
    handler_found: bool = False
    id_params: tuple[str, ...] = ()
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def key(self) -> tuple[str, str]:
        return (self.route.method, self.route.template)

    @property
    def declares_nothing(self) -> bool:
        return self.handler_found and not self.requires_auth and not self.roles and not self.ownership_check

    def evidence_of(self, *kinds: str) -> list[Evidence]:
        return [e for e in self.evidence if e.kind in kinds]


def evidence_dicts(items: list[Evidence]) -> list[dict[str, object]]:
    return [{"file": e.file, "line": e.line, "snippet": e.snippet, "kind": e.kind} for e in items]
