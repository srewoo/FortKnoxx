"""Join live findings and access-matrix cells to routes by (method, template)."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from urllib.parse import urlsplit

from ..routes.paths import normalise_template
from .model import IntendedPolicy

ANONYMOUS = frozenset({"anonymous", "anon", "unauthenticated", "none", "public", "guest"})
_CONCRETE_ID = re.compile(r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{4,}|[0-9a-f]{24})$", re.I)
_BL = re.compile(r"FK-BL0*(\d+)", re.I)


# Not "public", "static" or "templates": frameworks keep running code there (Laravel's public/index.php).
_SAMPLE_DIRS = frozenset({"docs", "doc", "example", "examples", "sample", "samples", "snippets", "fixtures",
                          "codefixes"})


def is_sample_file(path: str) -> bool:
    """In a folder that usually holds code to show or copy, not code that runs."""
    return any(part.lower() in _SAMPLE_DIRS for part in path.split("/")[:-1])


def clean_path(raw: str) -> str:
    """Strip scheme/host/query so ``https://h/rest/basket/1?x=1`` becomes ``/rest/basket/1``."""
    path = urlsplit(raw).path if "://" in raw else raw.split("?", 1)[0]
    return normalise_template("/" + path.strip().lstrip("/"))


def _segments_match(policy_tpl: str, other: str) -> bool:
    a = [s for s in policy_tpl.split("/") if s]
    b = [s for s in clean_path(other).split("/") if s]
    if len(a) != len(b):
        return False
    for x, y in zip(a, b, strict=True):
        if x == y or x.startswith("{") or (y.startswith("{") and _CONCRETE_ID.match(x)):
            continue
        return False
    return True


def method_ok(policy_method: str, other: str | None) -> bool:
    other = (other or "").upper()
    return not other or other == "ANY" or policy_method in (other, "ANY")


def policies_for(policies: Iterable[IntendedPolicy], method: str | None, path: str) -> list[IntendedPolicy]:
    hits = [p for p in policies if method_ok(p.route.method, method) and _segments_match(p.route.template, path)]
    return sorted(hits, key=lambda p: (not p.handler_found, is_sample_file(p.route.file), p.route.file, p.route.line))[:1]


def bl_number(test_id: str) -> int | None:
    m = _BL.search(test_id or "")
    return int(m.group(1)) if m else None


def finding_kind(test_id: str) -> str | None:
    """``object`` (BL001-009 and the form writes BL015/016), ``function`` (BL010), ``anonymous`` (BL011) or None."""
    n = bl_number(test_id)
    if n is None:
        return None
    return "object" if 1 <= n <= 9 or n in (15, 16) else "function" if n == 10 else "anonymous" if n == 11 else None


def is_confirmed(finding: Mapping[str, object]) -> bool:
    if finding.get("proof_outcome") not in (None, "confirmed"):
        return False
    return finding.get("runtime_verified") is not False and finding.get("triage_tier") != "needs_review"


def norm_role(role: str) -> str:
    return re.sub(r"^role_", "", role.strip().lower())
