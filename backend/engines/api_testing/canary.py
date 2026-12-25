"""Canary seeding: one oracle for every kind of leak (PRD B5; task 3.3).

Each identity creates objects in the collections it can write to, with a
unique value ``fkx-<identity>-<rand>`` in every text field. Every response
to every *other* identity is then searched passively (a transport
observer). A hit means data written by A reached B, through whatever
endpoint — including ones no BL test targets (search, export, feeds).

Precision rule: a hit is ``confirmed`` only when nothing says the object may be
meant for the reader (the runner judges that, see ``privacy.py``). A response
that carries canaries of two or more identities is a shared listing (a public
feed shows everyone's posts), so what it showed is not private.

Every created object is tracked and deleted at the end; ``verify_clean``
checks that no canary survives. Never run against production.
"""

from __future__ import annotations

import logging
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from engines.api_testing import session_health
from engines.api_testing.created import Made, created_by
from engines.api_testing.evidence import Step, build_evidence
from engines.api_testing.identities import Exchange, IdentitySession
from engines.api_testing.ledger import attack_context
from engines.api_testing.login_signals import undecided
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.recipes import LoginFailed
from engines.api_testing.shared_content import MAYBE_LISTED

logger = logging.getLogger(__name__)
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
    made: Made | None = None  # the ledger's record of it


def _unjudged(seeded: Seeded, reader: str) -> str:
    return "nothing shows the object is private to its owner."


@dataclass
class CanaryRegistry:
    """Tracks seeded values and observes every response for leaks."""

    seeded: dict[str, Seeded] = field(default_factory=dict)
    hits: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict)
    active: bool = True
    offered: set[str] = field(default_factory=set)  # values a shared listing showed to an ordinary user
    privileged: set[str] = field(default_factory=set)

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
        if len(owners) >= 2 and request.method == "GET" and reader not in self.privileged:
            self.offered |= found
        for value in foreign:
            key = (reader, self.seeded[value].identity, request.url.path)
            if key in self.hits:
                continue
            step = Step("attack", reader, Exchange(request.method, str(request.url.copy_with(query=None))),
                        response.status_code, {}, text[:2000], "")
            self.hits[key] = {"value": value, "reader": reader, "owner": self.seeded[value].identity,
                              "method": request.method, "path": request.url.path, "shared": shared,
                              "evidence": build_evidence([step])}

    def findings(self, doubt: Callable[[Seeded, str], str | None] = _unjudged) -> list[dict[str, Any]]:
        """``doubt(object, reader)``: why the read may be intended, ``""`` if it cannot be, None to drop it."""
        out = []
        for hit in self.hits.values():
            why = doubt(self.seeded[hit["value"]], hit["reader"])
            if why is None:
                continue
            if hit["shared"]:
                why = "the response also carried other users' data, so this may be a shared listing by design."
            out.append(_finding(hit, why))
        return out


def _finding(hit: dict[str, Any], doubt: str) -> dict[str, Any]:
    confirmed, anonymous = not doubt, hit["reader"] == "anonymous"
    return {
        "title": "Unauthenticated read of another user's data (canary)" if anonymous
        else "Cross-user data leak (canary)",
        "test_id": "FK-BL012", "rule_id": "FK-BL012",
        "severity": "high" if confirmed or doubt == MAYBE_LISTED else "info",
        "cwe": "CWE-306" if anonymous else "CWE-639",
        "owasp_category": "A01:2021 - Broken Access Control", "category": "DAST",
        "description": f"A value written by '{hit['owner']}' was returned to '{hit['reader']}' by "
                       f"{hit['method']} {hit['path']}." + ("" if confirmed else f" Not proven: {doubt}"),
        "file_path": hit["path"], "url": hit["path"], "line_start": 1, "line_end": 1,
        "detected_by": "FortKnoxx Canary", "runtime_verified": confirmed,
        "proof_outcome": "confirmed" if confirmed else "likely", "proof_kind": "marker",
        "proof_reason": doubt or "a value the owner planted was returned to another user",
        "evidence_bundle": hit["evidence"],
        **({} if confirmed else {"triage_tier": "needs_review"}),
    }


async def seed(registry: CanaryRegistry, session: IdentitySession, collection_url: str) -> Seeded | None:
    """Create one object in ``collection_url`` as ``session`` with a canary in every text field."""
    value = new_canary(session.identity.name)
    body = {f: value for f in _TEXT_FIELDS[:5]} | {"rating": 1}
    with attack_context("info_exposure"):
        made = (await created_by(session.client).create("setup", session, collection_url, body, tag=value)).made
    if made is None:
        return None
    seeded = Seeded(value, session.identity.name, made.collection_url, made.rid, made)
    registry.seeded[value] = seeded
    return seeded


async def _as_creator(session: IdentitySession | None, method: str, url: str) -> httpx.Response | None:
    """None when it could not be sent: one object must not cost the cleanup of the others."""
    if session is None:
        return None
    try:
        return await session.send(Exchange(method, url))
    except (SessionUnavailable, LoginFailed, httpx.HTTPError) as exc:
        logger.warning("cleanup %s %s was not sent: %s", method, url, type(exc).__name__)
        return None


async def cleanup(registry: CanaryRegistry, sessions: dict[str, IdentitySession]) -> int:
    """Delete every seeded object as its creator; return how many deletes failed."""
    registry.active = False
    failed = 0
    for seeded in list(registry.seeded.values()):
        session = sessions.get(seeded.identity)
        if session is None or seeded.made is None:
            failed += 1
            continue
        failed += 0 if await created_by(session.client).remove(seeded.made) else 1
    return failed


async def _proves_gone(session: IdentitySession, resp: httpx.Response, url: str) -> bool:
    """Only an answer the creator got while signed in says anything about the object."""
    if resp.status_code in (401, 403) or 300 <= resp.status_code < 400 or undecided(resp):
        return False
    if session_health.looks_signed_out(session, resp, url):
        return False
    if session.login_record.state != "verified":
        return True
    probe = session.probe
    if probe is None:
        return False  # a soft logout answers like a deleted object, and there is nothing to ask
    return not probe.looks_like_a_visitor(resp) or await session_health.alive(session) is True


async def verify_clean(
    registry: CanaryRegistry, sessions: dict[str, IdentitySession], unchecked: list[str] | None = None
) -> list[str]:
    """Canary values still readable by their owner after cleanup (should be empty).

    ``unchecked`` receives the addresses of objects whose removal could not be looked up.
    """
    remaining = []
    for seeded in registry.seeded.values():
        session = sessions.get(seeded.identity)
        if session is None or seeded.made is None:
            continue
        url = seeded.made.url
        resp = await _as_creator(session, "GET", url)
        if resp is not None and 200 <= resp.status_code < 300 and seeded.value in resp.text:
            remaining.append(seeded.value)
        elif unchecked is not None and (resp is None or not await _proves_gone(session, resp, url)):
            unchecked.append(url)
    return remaining
