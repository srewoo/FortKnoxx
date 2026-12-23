"""FK-BL010 function-level authorisation and FK-BL009 guessable IDs (task 3.2).

BFLA: a route the admin identity can use (real success) is replayed as a
normal user. Oracle: real success whose JSON shape matches the admin's
(same top-level keys) and which is not the app's catch-all page. Control:
anonymous on the same route must fail. Without an admin identity, routes
whose source guards or path say "admin" are tried, capped at ``likely``.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from typing import Any
from urllib.parse import urljoin

from engines.api_testing.actions import act
from engines.api_testing.context import ContextEngine, _json
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success
from engines.api_testing.safe_get import is_safe_to_open

ADMINISH = re.compile(r"(?:^|/|_|-)(?:admin|administration|manage(?:ment)?|internal|staff|ops|debug|metrics)"
                      r"(?:$|/|_|-)", re.IGNORECASE)


def _shape(text: str) -> tuple[str, ...] | None:
    doc = _json(text)
    if isinstance(doc, list):
        doc = doc[0] if doc and isinstance(doc[0], dict) else {}
    return tuple(sorted(doc)) if isinstance(doc, dict) else None


def candidate_routes(routes: list[tuple[str, str]], guards: dict[tuple[str, str], list[str]]) -> list[str]:
    out = set()
    for method, template in routes:
        if method not in ("GET", "ANY") or "{" in template or not is_safe_to_open(template):
            continue
        if ADMINISH.search(template) or any("admin" in g.lower() or "role" in g.lower()
                                            for g in guards.get((method, template), [])):
            out.add(template)
    return sorted(out)


def bfla_test(template: str, base_url: str, admin: IdentitySession | None, user: IdentitySession,
              anon: IdentitySession, catch_all: set[str]) -> ProofTest:
    url = urljoin(base_url.rstrip("/") + "/", template.lstrip("/"))
    state: dict[str, Any] = {}

    def oracle(resp) -> Verdict:
        if not is_real_success(resp) or hashlib.sha256(resp.content).hexdigest() in catch_all:
            return Verdict(False, "signature", "not a real response")
        same = state.get("shape") is None or _shape(resp.text) == state["shape"]
        return Verdict(same, "signature", "admin-shaped response" if same else "different shape")

    async def baseline() -> Run:
        if admin is None:
            return Run([], ok=True)
        resp, step = await act("baseline", admin, "GET", url)
        state["shape"] = _shape(resp.text) if is_real_success(resp) else None
        return Run([step], ok=is_real_success(resp))

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", url)
        return Run([step], verdict=oracle(resp))

    async def attack() -> Run:
        resp, step = await act("attack", user, "GET", url)
        return Run([step], verdict=oracle(resp))

    return ProofTest("FK-BL010", "Broken Function Level Authorization", "CWE-285", "high", template,
                     baseline, control, attack,
                     description=f"A normal user could call the privileged function {template}.",
                     max_outcome="confirmed" if admin is not None else "likely")


async def learn_catch_all(base_url: str, session: IdentitySession) -> set[str]:
    digests = set()
    for path in (f"fkx-{secrets.token_hex(6)}", f"api/fkx-{secrets.token_hex(6)}"):
        resp, _ = await act("setup", session, "GET", urljoin(base_url.rstrip("/") + "/", path))
        if resp is not None and resp.status_code == 200:
            digests.add(hashlib.sha256(resp.content).hexdigest())
    return digests


def guessable_id_findings(engine: ContextEngine) -> list[dict[str, Any]]:
    """FK-BL009: objects created by the scan received consecutive integer ids."""
    out = []
    by_collection: dict[str, list[int]] = {}
    for res in engine.resources.values():
        if res.basis == "created_by" and res.rid.isdigit():
            by_collection.setdefault(res.collection, []).append(int(res.rid))
    for collection, ids in sorted(by_collection.items()):
        ids.sort()
        if len(ids) >= 2 and any(b - a == 1 for a, b in zip(ids, ids[1:], strict=False)):
            out.append({
                "title": "Sequential, guessable object identifiers", "test_id": "FK-BL009", "rule_id": "FK-BL009",
                "severity": "low", "cwe": "CWE-639", "owasp_category": "A01:2021 - Broken Access Control",
                "category": "DAST", "file_path": f"{collection}/{{id}}", "url": collection, "line_start": 1,
                "line_end": 1, "detected_by": "FortKnoxx Context", "runtime_verified": False,
                "description": f"Objects created in {collection} received consecutive ids {ids[:5]}; any id "
                               "can be enumerated. This is only exploitable together with missing ownership checks.",
                "proof_outcome": "informational", "triage_tier": "needs_review", "collection": collection,
            })
    return out
