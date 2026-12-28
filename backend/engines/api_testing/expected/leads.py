"""Route leads: handlers the code scan found without a guard, tried with two users (ADR-024).

A missing guard in the code is a reason to test, never a finding: a gateway or middleware may
still refuse the request. Each lead ends with what the live tests saw, or "could not test".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from engines.api_testing.proof import METHOD_OF, ProofResult, ProofTest
from services.api_catalog import normalise

# Open by design: signing in, signing up, health and static files are not leads.
_OPEN = re.compile(
    r"(?:^|/)(?:login|logout|signin|sign-in|signup|sign-up|register|token|refresh|health|healthz|ready|"
    r"live|ping|status|metrics|docs|openapi(?:\.json)?|swagger|static|assets|favicon\.ico|robots\.txt)(?:/|$)",
    re.IGNORECASE,
)
_RANK = {"confirmed": 0, "needs_review": 1, "inconclusive": 2, "not_reproduced": 3, "could_not_test": 4}
_OUTCOME = {
    "confirmed": "confirmed", "likely": "needs_review", "informational": "needs_review",
    "inconclusive": "inconclusive", "not_vulnerable": "not_reproduced", "skipped": "could_not_test",
}  # fmt: skip
MAX_LISTED = 200


@dataclass(frozen=True)
class Lead:
    method: str
    template: str
    file: str = ""
    line: int | None = None

    @property
    def key(self) -> tuple[str, str]:
        return self.method, normalise(self.template)


def select(code_routes: list[dict[str, Any]]) -> list[Lead]:
    """Stored code routes with no guard at all, once per method and path."""
    seen: dict[tuple[str, str], Lead] = {}
    for doc in code_routes:
        template = str(doc.get("template") or "")
        if doc.get("guards") or not template or _OPEN.search(template):
            continue
        lead = Lead(
            str(doc.get("method") or "GET").upper(), template, str(doc.get("file") or ""), doc.get("line")
        )
        seen.setdefault(lead.key, lead)
    return list(seen.values())


def guards(code_routes: list[dict[str, Any]]) -> dict[tuple[str, str], list[str]]:
    """What the code says guards each route, for the function-level candidates."""
    return {
        (str(d["method"]).upper(), str(d["template"])): [str(g) for g in d["guards"]]
        for d in code_routes
        if d.get("guards")
    }


def _key(test: ProofTest) -> tuple[str, str]:
    method = (
        test.method or METHOD_OF.get(test.test_id) or (test.cell[0].split(" ", 1)[0] if test.cell else "GET")
    )
    path = urlparse(test.target).path if "://" in test.target else test.target
    return method.upper(), normalise(path or "/")


def add_back(leads: list[Lead], cut: list[ProofTest], limit: int = 100) -> list[ProofTest]:
    """Of the tests the cap dropped, those that try a lead. Nothing that runs today stops running."""
    wanted = {lead.key for lead in leads}
    return [test for test in cut if _key(test) in wanted][:limit]


def report(leads: list[Lead], results: list[ProofResult], added_back: int = 0) -> dict[str, Any]:
    """One row per lead with its strongest result. "could_not_test" is never read as refused."""
    seen: dict[tuple[str, str], list[str]] = {}
    for result in results:
        seen.setdefault(_key(result.test), []).append(_OUTCOME.get(result.outcome, "inconclusive"))
    items, by_outcome = [], {}
    for lead in leads:
        outcomes = seen.get(lead.key, [])
        outcome = min(outcomes, key=_RANK.__getitem__) if outcomes else "could_not_test"
        by_outcome[outcome] = by_outcome.get(outcome, 0) + 1
        items.append(
            {"method": lead.method, "template": lead.template, "file": lead.file, "line": lead.line,
             "outcome": outcome, "tests": len(outcomes)}
        )  # fmt: skip
    items.sort(key=lambda row: (_RANK[row["outcome"]], row["template"], row["method"]))
    return {
        "total": len(leads),
        "by_outcome": by_outcome,
        "added_back": added_back,
        "items": items[:MAX_LISTED],
    }
