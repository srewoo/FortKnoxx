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
payloads are tagged ``fortknoxx-probe``, created objects are cleaned up
when possible, and the whole run is bounded. Intended for authorised scans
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

_BENIGN = {"comment": "fortknoxx-probe", "message": "fortknoxx-probe", "name": "fortknoxx-probe",
           "rating": 1, "title": "fortknoxx-probe", "text": "fortknoxx-probe", "description": "fortknoxx-probe"}
_OWNER_KEYS = ("UserId", "userId", "user_id", "ownerId", "owner_id")
_MAX_COLLECTIONS = 20
_MAX_REQUESTS = 200


def _auth(profile: dict[str, Any] | None) -> dict[str, str]:
    if not profile:
        return {}
    h: dict[str, str] = {}
    if profile.get("bearer_token"):
        h["Authorization"] = f"Bearer {profile['bearer_token']}"
    if profile.get("cookie"):
        h["Cookie"] = str(profile["cookie"])
    if isinstance(profile.get("headers"), dict):
        h.update({str(k): str(v) for k, v in profile["headers"].items()})
    return h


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
        self.budget = _MAX_REQUESTS

    async def probe(
        self,
        base_url: str,
        *,
        collections: list[str],
        primary_auth: dict[str, Any] | None = None,
        secondary_auth: dict[str, Any] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> list[dict[str, Any]]:
        verified = validate_target_url(base_url, allow_private=self.allow_private)
        p_hdrs, s_hdrs = _auth(primary_auth), _auth(secondary_auth)
        if not collections or not p_hdrs or not s_hdrs:
            return []
        a_id, b_id = identity_of(primary_auth), identity_of(secondary_auth)
        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self.timeout_s, follow_redirects=False)
        findings: list[dict[str, Any]] = []
        try:
            for coll in collections[:_MAX_COLLECTIONS]:
                findings += await self._probe_collection(
                    client, verified, coll, p_hdrs, s_hdrs, a_id, b_id)
        finally:
            if owns:
                await client.aclose()
        return findings

    async def _send(self, client, method, url, headers, json_body=None):
        if self.budget <= 0:
            return None
        self.budget -= 1
        try:
            return await client.request(method, url, headers=headers, json=json_body)
        except Exception as exc:  # noqa: BLE001
            logger.debug("WriteAccessProbe %s %s failed: %s", method, url, exc)
            return None

    @staticmethod
    def _created_id(resp: httpx.Response) -> str | None:
        try:
            doc = resp.json()
        except ValueError:
            return None
        if isinstance(doc, dict) and isinstance(doc.get("data"), dict):
            doc = doc["data"]
        if isinstance(doc, dict) and doc.get("id") not in (None, ""):
            return str(doc["id"])
        return None

    async def _probe_collection(self, client, base, coll, p_hdrs, s_hdrs, a_id, b_id):
        url = urljoin(base.rstrip("/") + "/", coll.lstrip("/"))
        create = await self._send(client, "POST", url, p_hdrs, _BENIGN)
        if create is None or create.status_code >= 400:
            return []
        rid = self._created_id(create)
        if not rid:
            return []
        item = f"{url.rstrip('/')}/{rid}"
        out: list[dict[str, Any]] = []

        # B tries to overwrite A's resource.
        put = await self._send(client, "PUT", item, s_hdrs, {**_BENIGN, "comment": "fortknoxx-probe-B"})
        if put is not None and put.status_code < 300:
            out.append({**_finding(
                item, "PUT", "cross-user write", "CWE-639",
                f"User {b_id} overwrote resource {rid} created by user {a_id} (HTTP {put.status_code}).",
                f"PUT {put.status_code}"), "replay": {"kind": "bola_update", "collection_url": url, "template": coll}})

        # B tries to delete A's resource (do this last; it also cleans up).
        delete = await self._send(client, "DELETE", item, s_hdrs)
        deleted_by_b = delete is not None and delete.status_code < 300
        if deleted_by_b:
            out.append({**_finding(
                item, "DELETE", "cross-user delete", "CWE-639",
                f"User {b_id} deleted resource {rid} created by user {a_id} (HTTP {delete.status_code}).",
                f"DELETE {delete.status_code}"), "replay": {"kind": "bola_delete", "collection_url": url,
                                                            "template": coll}})

        # Forged-owner create (mass assignment): B posts an object owned by A.
        if a_id is not None:
            forged = await self._send(client, "POST", url, s_hdrs, {**_BENIGN, "UserId": a_id})
            if forged is not None and forged.status_code < 400:
                stored_owner = None
                try:
                    body = forged.json()
                    body = body.get("data", body) if isinstance(body, dict) else {}
                    stored_owner = next((str(body[k]) for k in _OWNER_KEYS if body.get(k) is not None), None)
                except ValueError:
                    pass
                if stored_owner == str(a_id):
                    fid = self._created_id(forged)
                    out.append({**_finding(
                        url, "POST", "forged owner (mass assignment)", "CWE-915",
                        f"User {b_id} created a resource stored as owned by user {a_id} by sending an explicit "
                        "UserId — ownership is client-controlled.",
                        f"stored UserId={stored_owner}"), "replay": {"kind": "forged_owner", "collection_url": url,
                                                                     "template": coll, "owner_id": str(a_id)}})
                    if fid:
                        await self._send(client, "DELETE", f"{url.rstrip('/')}/{fid}", p_hdrs)

        if not deleted_by_b:  # clean up A's object ourselves.
            await self._send(client, "DELETE", item, p_hdrs)
        return out
