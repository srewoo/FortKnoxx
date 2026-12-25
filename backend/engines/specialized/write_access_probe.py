"""Write-side (state-changing) broken-access-control probe.

Read-side IDOR is covered by ``MultiRoleProber``; this covers the write
side: can user B modify or delete a resource that user A owns, and can a
user forge the owner field on create (mass assignment)?

For each REST collection template (e.g. ``/api/Feedbacks``) it runs a
create → cross-user-mutate flow with **benign** payloads against throwaway
test targets:

1. As A: ``POST`` a benign object; capture its id and confirm A owns it.
2. As B: ``PUT``/``PATCH`` a benign change, then ``DELETE``, on A's id.
   A 2xx means B changed A's resource → broken function/object-level
   access control (CWE-285/639).
3. As B (or anon): ``POST`` with an explicit ``UserId`` of A. If the
   server stores it, ownership is forgeable (mass assignment, CWE-915).

Only collections explicitly derived from the app's own API are touched,
payloads are tagged ``fortknoxx-probe``, everything created goes into the
scan's creation ledger and is deleted, and the whole run is bounded. Intended for authorised scans
of disposable test deployments.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from engines.specialized.multi_role_probe import identity_of
from services.target_guard import validate_target_url

logger = logging.getLogger(__name__)

_BENIGN = {
    "comment": "fortknoxx-probe",
    "message": "fortknoxx-probe",
    "name": "fortknoxx-probe",
    "rating": 1,
    "title": "fortknoxx-probe",
    "text": "fortknoxx-probe",
    "description": "fortknoxx-probe",
}
_OWNER_KEYS = ("UserId", "userId", "user_id", "ownerId", "owner_id")
_MAX_COLLECTIONS = 20


def _finding(url, method, kind, cwe, detail, evidence) -> dict[str, Any]:
    return {
        "title": f"Broken Access Control ({kind})",
        "severity": "high",
        "category": "DAST",
        "type": f"Broken Access Control ({kind})",
        "owasp_category": "A01:2021 - Broken Access Control",
        "cwe": cwe,
        "description": detail,
        "evidence": str(evidence)[:300],
        "file_path": urlparse(url).path or "/",
        "url": url,
        "method": method,
        "line_start": 1,
        "line_end": 1,
        "detected_by": "WriteAccessProbe",
        "runtime_verified": True,
    }


def _is_page(resp: httpx.Response | None) -> bool:
    if resp is None or not resp.content:
        return False
    try:
        resp.json()
    except ValueError:
        return True
    return False


def collections_from_templates(templates: list[str]) -> list[str]:
    """REST collections (``/api/Feedbacks``) whose item form (``/{id}``) also exists."""
    items = {t for t in templates if t.endswith("/{id}")}
    collections = []
    for t in templates:
        if "{id}" not in t and f"{t}/{{id}}" in items:
            collections.append(t)
    return sorted(dict.fromkeys(collections))


class WriteAccessProbe:
    def __init__(self, *, allow_private: bool = False, timeout_s: float = 10.0) -> None:
        self.allow_private = allow_private
        self.timeout_s = timeout_s
        self.test_data_left_at: list[dict[str, Any]] = []  # what the last run could not delete
        self.collections_left_out = 0

    def report(self) -> dict[str, Any]:
        """How the last run ended, in the shape every live stage reports it."""
        warnings = []
        if self.collections_left_out:
            warnings.append(
                f"The write check left out {self.collections_left_out} collections because of a limit."
            )
        if self.test_data_left_at:
            warnings.append(f"{len(self.test_data_left_at)} test items may still be on the target.")
        ended = {"status": "partial", "reason": warnings[0]} if warnings else {"status": "completed"}
        return {**ended, "warnings": warnings, "test_data_left_at": self.test_data_left_at}

    async def probe(
        self,
        base_url: str,
        *,
        collections: list[str],
        primary_auth: dict[str, Any] | None = None,
        secondary_auth: dict[str, Any] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> list[dict[str, Any]]:
        from engines.api_testing.created import created_by
        from engines.api_testing.identities import IdentitySession, identity_from_auth_config

        verified = validate_target_url(base_url, allow_private=self.allow_private)
        self.test_data_left_at, self.collections_left_out = [], max(0, len(collections) - _MAX_COLLECTIONS)
        if not collections or not primary_auth or not secondary_auth:
            return []
        if self.collections_left_out:
            logger.warning("write probe left out %d collections", self.collections_left_out)
        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self.timeout_s, follow_redirects=False)
        a = IdentitySession(identity_from_auth_config("primary", primary_auth), client)
        b = IdentitySession(identity_from_auth_config("secondary", secondary_auth), client)
        ids = (identity_of(primary_auth), identity_of(secondary_auth))
        ledger = created_by(client)
        findings: list[dict[str, Any]] = []
        try:
            for coll in collections[:_MAX_COLLECTIONS]:
                url = urljoin(verified.rstrip("/") + "/", coll.lstrip("/")).rstrip("/")
                findings += await _probe_collection(ledger, url, coll, a, b, ids)
        finally:
            self.test_data_left_at = await ledger.sweep()
            if owns:
                await client.aclose()
        return findings


async def _probe_collection(ledger, url, coll, a, b, ids) -> list[dict[str, Any]]:
    from engines.api_testing.actions import act

    a_id, b_id = ids
    created = await ledger.create("setup", a, url, _BENIGN)
    if created.made is None:
        return []
    made, rid = created.made, created.made.rid
    out: list[dict[str, Any]] = []

    # B tries to overwrite A's resource. Both methods: guarding PUT says nothing about PATCH, and a
    # success code alone proves nothing until the proof protocol has read the record back.
    refused = False
    for method in ("PUT", "PATCH"):
        body = {**_BENIGN, "comment": f"fortknoxx-probe-B-{method.lower()}"}
        resp, step = await act("attack", b, method, made.url, body)
        # Where one method is refused, a web page answering the other is a catch-all, not a write.
        if step.status is not None and step.status < 300 and not (refused and _is_page(resp)):
            detail = f"User {b_id} overwrote resource {rid} created by user {a_id} (HTTP {step.status})."
            found = _finding(
                made.url, method, "cross-user write", "CWE-639", detail, f"{method} {step.status}"
            )
            replay = {"kind": "bola_update", "collection_url": url, "template": coll, "method": method}
            out.append({**found, "replay": replay})
        refused = refused or step.status in (401, 403)

    # B tries to delete A's resource.
    _, step = await act("attack", b, "DELETE", made.url)
    if step.status is not None and step.status < 300:
        detail = f"User {b_id} deleted resource {rid} created by user {a_id} (HTTP {step.status})."
        found = _finding(made.url, "DELETE", "cross-user delete", "CWE-639", detail, f"DELETE {step.status}")
        out.append({**found, "replay": {"kind": "bola_delete", "collection_url": url, "template": coll}})
    await ledger.remove(made)  # whatever B's delete claimed

    if a_id is not None:
        out += await _forged_owner(ledger, url, coll, a, b, ids)
    return out


async def _forged_owner(ledger, url, coll, a, b, ids) -> list[dict[str, Any]]:
    """Mass assignment: B posts an object owned by A."""
    a_id, b_id = ids
    forged = await ledger.create("attack", b, url, {**_BENIGN, "UserId": a_id}, also=(a,))
    if forged.made is None:
        return []
    record = forged.made.record
    stored_owner = next((str(record[k]) for k in _OWNER_KEYS if record.get(k) is not None), None)
    await ledger.remove(forged.made)
    if stored_owner != str(a_id):
        return []
    detail = (
        f"User {b_id} created a resource stored as owned by user {a_id} by sending an explicit "
        "UserId — ownership is client-controlled."
    )
    found = _finding(
        url, "POST", "forged owner (mass assignment)", "CWE-915", detail, f"stored UserId={stored_owner}"
    )
    replay = {"kind": "forged_owner", "collection_url": url, "template": coll, "owner_id": str(a_id)}
    return [{**found, "replay": replay}]
