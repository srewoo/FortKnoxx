"""Multi-role & unauthenticated differential prober (unauth APIs, cross-user IDOR).

Two kinds of paths are probed with GET as anonymous, primary and secondary:

* **Declared** paths (``paths``): the operator asserts they are protected, so
  an anonymous 200 is a candidate the proof protocol decides. Two users getting
  the same payload is only a lead (shared content looks exactly like that), and
  a GraphQL page or endpoint answering anyone is information, not a flaw.
* **Harvested** templates (``templates``, e.g. ``/rest/basket/{id}`` scraped
  from JS bundles): nothing is known about them, so a finding needs evidence
  of *ownership* — a JSON object whose owner field (``UserId``, ``ownerId``…)
  names a different user than the requester, on an endpoint anonymous users
  cannot read. Public resources carry no owner and are never flagged.

Every response is compared with the app's catch-all page (an SPA answers any
unknown path with ``200 index.html``) so the router itself is never reported.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
from typing import Any
from urllib.parse import urljoin

import httpx

from services.target_guard import validate_target_url

logger = logging.getLogger(__name__)

_OWNER_KEYS = ("UserId", "userId", "user_id", "ownerId", "owner_id", "OwnerId", "customerId", "customer_id", "accountId", "account_id")
_ID_CLAIMS = ("id", "user_id", "userId", "uid", "sub")
_MAX_REQUESTS = 1500
_SMALL_IDS = (1, 2, 3)


def _auth_headers(profile: dict[str, Any] | None) -> dict[str, str]:
    if not profile:
        return {}
    hdrs: dict[str, str] = {}
    if profile.get("bearer_token"):
        hdrs["Authorization"] = f"Bearer {profile['bearer_token']}"
    if profile.get("cookie"):
        hdrs["Cookie"] = str(profile["cookie"])
    if isinstance(profile.get("headers"), dict):
        hdrs.update({str(k): str(v) for k, v in profile["headers"].items()})
    return hdrs


def identity_of(profile: dict[str, Any] | None) -> str | None:
    """The requester's user id: explicit ``user_id`` or the JWT's id claim.

    The JWT is decoded *without* verification — it is the operator's own
    test token and the value is only used to recognise ownership.
    """
    if not profile:
        return None
    if profile.get("user_id") is not None:
        return str(profile["user_id"])
    token = str(profile.get("bearer_token") or "")
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, json.JSONDecodeError):
        return None
    for scope in (claims, claims.get("data") if isinstance(claims.get("data"), dict) else {}):
        for key in _ID_CLAIMS:
            if scope.get(key) not in (None, ""):
                return str(scope[key])
    return None


def _owner_of(body: str) -> str | None:
    """Owner id of a single JSON object (optionally wrapped in ``{"data": {...}}``)."""
    try:
        doc = json.loads(body)
    except (ValueError, TypeError):
        return None
    if isinstance(doc, dict) and isinstance(doc.get("data"), dict):
        doc = doc["data"]
    if not isinstance(doc, dict):
        return None  # lists are collections; ownership per item is ambiguous
    for key in _OWNER_KEYS:
        if doc.get(key) not in (None, ""):
            return str(doc[key])
    return None


def _digest(resp: httpx.Response) -> str:
    return hashlib.sha256(resp.content).hexdigest()


# A candidate nothing can prove: listed for a person, never counted as a finding.
_LEAD = {"severity": "info", "runtime_verified": False, "triage_tier": "needs_review"}


def _finding(title: str, category: str, cwe: str, target: str, description: str, evidence: str) -> dict[str, Any]:
    return {
        "title": title,
        "severity": "high",
        "category": category,
        "owasp_category": "A01",
        "cwe": cwe,
        "description": description,
        "evidence": evidence[:300],
        "file_path": target,
        "line_start": 1,
        "line_end": 1,
        "detected_by": "MultiRoleProber",
        "runtime_verified": True,
    }


def _is_graphql(url: str, resp: httpx.Response) -> bool:
    page = resp.text[:20_000].lower()
    title = re.search(r"<title[^>]*>([^<]*)</title>", page)  # a page that merely links to a console is not one
    console = bool(title) and any(n in title.group(1) for n in ("graphiql", "graphql playground", "apollo sandbox"))
    return console or url.split("?")[0].rstrip("/").endswith(("graphql", "graphiql"))


def _graphql_page(target: str, body: str) -> dict[str, Any]:
    found = _finding(
        "GraphQL page reachable without login", "information-disclosure", "CWE-200", target,
        f"{target} answers without login. That is common for a GraphQL endpoint or console and proves no "
        "access to protected data.", body)
    return {**found, **_LEAD}


class MultiRoleProber:
    """Replays GET probes across anonymous, primary and secondary sessions."""

    def __init__(self, *, allow_private: bool = False, timeout_s: float = 10.0) -> None:
        self.allow_private = allow_private
        self.timeout_s = timeout_s

    async def probe(
        self,
        base_url: str,
        *,
        paths: list[str],
        templates: list[str] | None = None,
        primary_auth: dict[str, Any] | None = None,
        secondary_auth: dict[str, Any] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> list[dict[str, Any]]:
        verified_base = validate_target_url(base_url, allow_private=self.allow_private)
        if not paths and not templates:
            return []
        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self.timeout_s, follow_redirects=False)
        try:
            run = _ProbeRun(client, verified_base, primary_auth, secondary_auth)
            await run.learn_catch_all()
            findings = await run.declared(paths)
            findings += await run.harvested(templates or [])
            return findings
        finally:
            if owns:
                await client.aclose()


class _ProbeRun:
    def __init__(self, client: httpx.AsyncClient, base: str, primary: dict | None, secondary: dict | None) -> None:
        self.client, self.base = client, base.rstrip("/") + "/"
        self.p_hdrs, self.s_hdrs = _auth_headers(primary), _auth_headers(secondary)
        self.p_id, self.s_id = identity_of(primary), identity_of(secondary)
        self.catch_all: set[str] = set()
        self.budget = _MAX_REQUESTS

    async def _get(self, url: str, headers: dict[str, str] | None = None) -> httpx.Response | None:
        if self.budget <= 0:
            return None
        self.budget -= 1
        try:
            return await self.client.get(url, headers=headers or None)
        except Exception as exc:  # noqa: BLE001 — one failed probe must not end the run
            logger.debug("MultiRoleProber request failed for %s: %s", url, exc)
            return None

    def _real(self, resp: httpx.Response | None) -> bool:
        return bool(resp is not None and resp.status_code == 200 and len(resp.text.strip()) > 2
                    and _digest(resp) not in self.catch_all)

    async def learn_catch_all(self) -> None:
        for path in (f"fortknoxx-{secrets.token_hex(6)}", f"api/fortknoxx-{secrets.token_hex(6)}"):
            resp = await self._get(urljoin(self.base, path))
            if resp is not None and resp.status_code == 200:
                self.catch_all.add(_digest(resp))

    async def declared(self, paths: list[str]) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for raw in paths:
            target = urljoin(self.base, raw.lstrip("/"))
            anon = await self._get(target)
            if anon is None:
                continue
            graphql = _is_graphql(target, anon)
            if self.p_hdrs and self._real(anon):
                findings.append(_graphql_page(target, anon.text) if graphql else self._open(raw, target, anon.text))
            if self.p_hdrs and self.s_hdrs and not graphql:
                p_resp, s_resp = await self._get(target, self.p_hdrs), await self._get(target, self.s_hdrs)
                if self._real(p_resp) and self._real(s_resp) and p_resp.text == s_resp.text:
                    findings.append(self._same_for_both(raw, target, s_resp.text))
        return findings

    def _open(self, template: str, target: str, body: str) -> dict[str, Any]:
        found = _finding(
            "Unauthenticated Access to Protected Endpoint", "unauthenticated-access", "CWE-306", target,
            f"Endpoint {target} returned HTTP 200 with body without authentication.", body)
        found["replay"] = {"kind": "declared_anon", "url": target, "template": template, "base_url": self.base}
        return found

    def _same_for_both(self, template: str, target: str, body: str) -> dict[str, Any]:
        found = _finding(
            "Potential Cross-Tenant Access / Missing Authorization", "cross-tenant-idor", "CWE-639", target,
            f"Endpoint {target} returned identical 200 payload for primary and secondary tenant sessions. "
            "Shared content looks the same, so this needs a decision.", body)
        if self.p_id and self.s_id and self.p_id != self.s_id and _owner_of(body) == self.p_id:
            found["replay"] = {"kind": "bola_read", "url": target, "template": template, "owner_id": self.p_id,
                               "attacker": "secondary", "attacker_id": self.s_id}
            return found
        return {**found, **_LEAD}

    async def harvested(self, templates: list[str]) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        ids = [i for i in dict.fromkeys([self.p_id, self.s_id, *map(str, _SMALL_IDS)]) if i]
        for template in templates:
            urls = [template.replace("{id}", i) for i in ids] if "{id}" in template else [template]
            for path in urls:
                finding = await self._check_object(urljoin(self.base, path.lstrip("/")), template)
                if finding:
                    findings.append(finding)
                    break  # one finding per template
        return findings

    async def _check_object(self, target: str, template: str) -> dict[str, Any] | None:
        anon = await self._get(target)
        if anon is None:
            return None
        anon_owner = _owner_of(anon.text) if self._real(anon) else None
        if anon_owner is not None:
            found = _finding(
                "Unauthenticated Access to User-Owned Data", "unauthenticated-access", "CWE-306", target,
                f"{template}: anonymous request returned an object owned by user {anon_owner}.", anon.text)
            found["replay"] = {"kind": "unauth_read", "url": target, "template": template,
                               "owner_id": anon_owner, "base_url": self.base}
            return found
        if self._real(anon):
            return None  # public resource: readable by anyone, nothing to authorise
        for hdrs, me in ((self.s_hdrs, self.s_id), (self.p_hdrs, self.p_id)):
            if not hdrs or me is None:
                continue
            resp = await self._get(target, hdrs)
            owner = _owner_of(resp.text) if self._real(resp) else None
            if owner is not None and owner != me:
                found = _finding(
                    "Broken Object Level Authorization (IDOR)", "cross-tenant-idor", "CWE-639", target,
                    f"{template}: user {me} read an object owned by user {owner}; anonymous access is denied, "
                    "so the endpoint authenticates but does not check ownership.", resp.text)
                found["replay"] = {"kind": "bola_read", "url": target, "template": template, "owner_id": owner,
                                   "attacker": "secondary" if hdrs is self.s_hdrs else "primary",
                                   "attacker_id": me}
                return found
        return None
