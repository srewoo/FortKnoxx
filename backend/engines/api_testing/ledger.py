"""Request ledger: what a scan actually sent (task 2.3).

Built from the requests the guarded transport really sent, not from what
a test claims it did. Tests set the attack class and identity in a context
variable (``attack_context``); ``IdentitySession`` sets the identity. Each
request is then mapped to a route template.

Most misses in practice are attack classes *never tried* on a route, not
attacks that failed — the ledger makes that visible.
"""

from __future__ import annotations

import contextvars
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime

ATTACK_CLASSES = (
    "discovery", "authz_read", "authz_write", "bfla", "unauthenticated", "auth_bypass", "mass_assignment",
    "injection_sql", "injection_nosql", "injection_cmd", "xss", "ssrf", "path_traversal", "business_logic",
    "info_exposure", "graphql", "ssti", "xxe", "open_redirect",
)

_CONTEXT: contextvars.ContextVar[dict[str, str]] = contextvars.ContextVar("fkx_attack", default={})
_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,})$",
                         re.IGNORECASE)


@contextmanager
def attack_context(attack_class: str | None = None, identity: str | None = None) -> Iterator[None]:
    """Tag requests sent inside the block; unset fields inherit from the outer block."""
    current = dict(_CONTEXT.get())
    if attack_class:
        current["attack_class"] = attack_class
    if identity:
        current["identity"] = identity
    token = _CONTEXT.set(current)
    try:
        yield
    finally:
        _CONTEXT.reset(token)


def current_tags() -> dict[str, str]:
    tags = _CONTEXT.get()
    return {"attack_class": tags.get("attack_class", "discovery"), "identity": tags.get("identity", "unknown")}


def _template_regex(template: str) -> re.Pattern[str]:
    parts = re.split(r"(\{[^}]+\})", template.rstrip("/") or "/")
    return re.compile("^" + "".join("[^/]+" if p.startswith("{") else re.escape(p) for p in parts) + "/?$")


def heuristic_template(path: str) -> str:
    """Numeric, UUID and long-hex segments become ``{id}``."""
    return "/".join("{id}" if _ID_SEGMENT.match(seg) else seg for seg in path.split("/")) or "/"


@dataclass
class RequestLedger:
    known_templates: list[str] = field(default_factory=list)
    rows: dict[tuple[str, str], dict] = field(default_factory=dict)
    target_lost: bool = False  # the target stopped answering at some point (set by the guarded transport)

    def __post_init__(self) -> None:
        # Most specific first: fewer parameters, then longer literal text.
        ordered = sorted(set(self.known_templates), key=lambda t: (t.count("{"), -len(t)))
        self._compiled = [(t, _template_regex(t)) for t in ordered]

    def add_templates(self, templates: list[str]) -> None:
        self.known_templates = sorted(set(self.known_templates) | set(templates))
        self.__post_init__()

    def templatize(self, path: str) -> str:
        for template, regex in self._compiled:
            if regex.match(path):
                return template
        return heuristic_template(path)

    def record(self, method: str, path: str, status: int | None) -> None:
        tags = current_tags()
        key = (method.upper(), self.templatize(path))
        row = self.rows.setdefault(key, {"method": key[0], "template": key[1], "attack_classes": set(),
                                         "identities": set(), "requests": 0, "statuses": {}})
        row["attack_classes"].add(tags["attack_class"])
        row["identities"].add(tags["identity"])
        row["requests"] += 1
        bucket = f"{(status or 0) // 100}xx"
        row["statuses"][bucket] = row["statuses"].get(bucket, 0) + 1

    def snapshot(self) -> list[dict]:
        now = datetime.now(UTC).isoformat()
        return [{**row, "attack_classes": sorted(row["attack_classes"]),
                 "identities": sorted(row["identities"]), "last_tested": now}
                for row in self.rows.values()]


async def tagged(attack_class: str, awaitable):
    """Await ``awaitable`` with its requests tagged as ``attack_class``."""
    with attack_context(attack_class):
        return await awaitable
