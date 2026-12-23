"""Canary seeding: one oracle for every kind of leak (PRD B5; task 3.3).

Each identity creates objects in the collections it can write to, with a
unique value ``fkx-<identity>-<rand>`` in every text field. Every response
to every *other* identity is then searched passively (a transport
observer). A hit means data written by A reached B, through whatever
endpoint — including ones no BL test targets (search, export, feeds).

Precision rule: a response that carries canaries of two or more
identities is a shared listing (a public feed shows everyone's posts), so
such hits are ``likely`` (needs review), not ``confirmed``.

Every created object is tracked and deleted at the end; ``verify_clean``
checks that no canary survives. Never run against production.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import Any

import httpx

from engines.api_testing.evidence import Step, build_evidence
from engines.api_testing.identities import Exchange, IdentitySession
from engines.api_testing.ledger import attack_context
from engines.specialized.write_access_probe import WriteAccessProbe

CANARY = re.compile(r"fkx-([a-z0-9_]+)-([0-9a-f]{12})")
_TEXT_FIELDS = ("comment", "message", "name", "title", "text", "description", "content", "body", "note")


def new_canary(identity: str) -> str:
    return f"fkx-{re.sub('[^a-z0-9_]', '_', identity.lower())}-{secrets.token_hex(6)}"


@dataclass
class Seeded:
    value: str
    identity: str
    collection_url: str
    rid: str


@dataclass
class CanaryRegistry:
    """Tracks seeded values and observes every response for leaks."""

    seeded: dict[str, Seeded] = field(default_factory=dict)
    hits: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict)
    active: bool = True

    def owner_of(self, value: str) -> str | None:
        seeded = self.seeded.get(value)
        return seeded.identity if seeded else None

    # ResponseObserver
    def observe(self, request: httpx.Request, response: httpx.Response, tags: dict[str, str]) -> None:
        if not self.active or not self.seeded or not 200 <= response.status_code < 300:
            return
        text = response.text
        found = {m.group(0) for m in CANARY.finditer(text) if m.group(0) in self.seeded}
        reader = tags.get("identity", "unknown")
        foreign = sorted(v for v in found if self.seeded[v].identity != reader)
        if not foreign:
            return
        owners = {self.seeded[v].identity for v in found}
        shared = len(owners) >= 2 or any(self.seeded[v].identity == reader for v in found)
        for value in foreign:
            key = (reader, self.seeded[value].identity, request.url.path)
            if key in self.hits:
                continue
            step = Step("attack", reader, Exchange(request.method, str(request.url.copy_with(query=None))),
                        response.status_code, {}, text[:2000], "")
            self.hits[key] = {"value": value, "reader": reader, "owner": self.seeded[value].identity,
                              "method": request.method, "path": request.url.path, "shared": shared,
                              "evidence": build_evidence([step])}

    def findings(self) -> list[dict[str, Any]]:
        out = []
        for hit in self.hits.values():
            confirmed = not hit["shared"]
            anonymous = hit["reader"] == "anonymous"
            out.append({
                "title": "Unauthenticated read of another user's data (canary)" if anonymous
                else "Cross-user data leak (canary)",
                "test_id": "FK-BL012", "rule_id": "FK-BL012",
                "severity": "high" if confirmed else "info",
                "cwe": "CWE-306" if anonymous else "CWE-639",
                "owasp_category": "A01:2021 - Broken Access Control", "category": "DAST",
                "description": f"A value written by '{hit['owner']}' was returned to '{hit['reader']}' by "
                               f"{hit['method']} {hit['path']}."
                               + ("" if confirmed else " The response also carried other users' data, so this "
                                                       "may be a shared listing by design."),
                "file_path": hit["path"], "url": hit["path"], "line_start": 1, "line_end": 1,
                "detected_by": "FortKnoxx Canary", "runtime_verified": confirmed,
                "proof_outcome": "confirmed" if confirmed else "likely", "proof_kind": "marker",
                "evidence_bundle": hit["evidence"],
                **({} if confirmed else {"triage_tier": "needs_review"}),
            })
        return out


async def seed(registry: CanaryRegistry, session: IdentitySession, collection_url: str) -> Seeded | None:
    """Create one object in ``collection_url`` as ``session`` with a canary in every text field."""
    value = new_canary(session.identity.name)
    body = {f: value for f in _TEXT_FIELDS[:5]} | {"rating": 1}
    with attack_context("info_exposure"):
        resp = await session.send(Exchange("POST", collection_url, json=body))
    rid = WriteAccessProbe._created_id(resp) if resp.status_code < 400 else None
    if not rid:
        return None
    seeded = Seeded(value, session.identity.name, collection_url.rstrip("/"), rid)
    registry.seeded[value] = seeded
    return seeded


async def cleanup(registry: CanaryRegistry, sessions: dict[str, IdentitySession]) -> int:
    """Delete every seeded object as its creator; return how many deletes failed."""
    registry.active = False
    failed = 0
    for seeded in list(registry.seeded.values()):
        session = sessions.get(seeded.identity)
        resp = await session.send(Exchange("DELETE", f"{seeded.collection_url}/{seeded.rid}")) if session else None
        failed += 0 if resp is not None and resp.status_code in (200, 202, 204, 404) else 1
    return failed


async def verify_clean(registry: CanaryRegistry, sessions: dict[str, IdentitySession]) -> list[str]:
    """Canary values still readable by their owner after cleanup (should be empty)."""
    remaining = []
    for seeded in registry.seeded.values():
        session = sessions.get(seeded.identity)
        if session is None:
            continue
        resp = await session.send(Exchange("GET", f"{seeded.collection_url}/{seeded.rid}"))
        if 200 <= resp.status_code < 300 and seeded.value in resp.text:
            remaining.append(seeded.value)
    return remaining
