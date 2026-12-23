"""NoSQL (MongoDB-operator) injection probe for live targets.

ZAP's stable image has no NoSQL-injection active rule, so classic DAST
misses the whole class. This sends MongoDB query operators where a string
is expected and looks for three signals, each with a baseline to rule out
chance:

* **Auth/filter bypass** (boolean): ``field[$ne]=`` or ``field[$gt]=``
  returns markedly *more* data than the honest value — the query's filter
  was neutralised.
* **Operator injection error**: a ``$where`` / malformed-operator payload
  triggers a 500 where the honest value returns 2xx — the input reaches a
  query evaluator.
* **JSON body operator**: for JSON endpoints, ``{"field": {"$ne": null}}``
  behaves differently from ``{"field": "<value>"}``.

Everything is a GET or a single benign POST; no data is written or deleted.
Findings are ``runtime_verified`` so they bypass the evidence gate.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx

from services.target_guard import validate_target_url

logger = logging.getLogger(__name__)

# Operator payloads for query-string / form params. Each maps a param to an
# operator object; httpx encodes ``field[$ne]=`` style keys for us.
_BYPASS_OPS = ("[$ne]", "[$gt]", "[$regex]")
_ERROR_OPS = ("[$where]",)
_MAX_ENDPOINTS = 60
_MAX_REQUESTS = 400
_LEN_RATIO = 1.5  # bypass body must be >=1.5x the honest body to count


def _finding(url: str, method: str, param: str, kind: str, detail: str, evidence: str) -> dict[str, Any]:
    return {
        "title": f"NoSQL Injection ({kind})",
        "severity": "high",
        "category": "DAST",
        "type": "NoSQL Injection",
        "owasp_category": "A03:2021 - Injection",
        "cwe": "CWE-943",
        "description": detail,
        "evidence": evidence[:300],
        "file_path": urlparse(url).path or "/",
        "url": url,
        "method": method,
        "param": param,
        "line_start": 1,
        "line_end": 1,
        "detected_by": "NoSqlProbe",
        "runtime_verified": True,
    }


class NoSqlProbe:
    """Boolean/error-based MongoDB operator injection against live endpoints."""

    def __init__(self, *, allow_private: bool = False, timeout_s: float = 10.0) -> None:
        self.allow_private = allow_private
        self.timeout_s = timeout_s
        self.budget = _MAX_REQUESTS

    async def probe(
        self,
        base_url: str,
        *,
        get_endpoints: list[str] | None = None,
        login_paths: list[str] | None = None,
        headers: dict[str, str] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> list[dict[str, Any]]:
        verified = validate_target_url(base_url, allow_private=self.allow_private)
        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self.timeout_s, follow_redirects=False)
        findings: list[dict[str, Any]] = []
        try:
            for raw in (get_endpoints or [])[:_MAX_ENDPOINTS]:
                findings += await self._probe_query_params(client, verified, raw, headers)
            for raw in (login_paths or []):
                findings += await self._probe_login_bypass(client, verified, raw, headers)
        finally:
            if owns:
                await client.aclose()
        # One finding per (url, param, kind).
        seen, unique = set(), []
        for f in findings:
            key = (f["url"].split("?")[0], f["param"], f["type"])
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    async def _get(self, client, url, headers):
        if self.budget <= 0:
            return None
        self.budget -= 1
        try:
            return await client.get(url, headers=headers or None)
        except Exception as exc:  # noqa: BLE001
            logger.debug("NoSqlProbe GET failed for %s: %s", url, exc)
            return None

    async def _probe_query_params(self, client, base, raw_path, headers):
        """Only meaningful for endpoints that already carry query params."""
        url = urljoin(base.rstrip("/") + "/", raw_path.lstrip("/"))
        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        if not params:
            return []
        baseline = await self._get(client, url, headers)
        for honest in ("0", ""):  # the value may just match nothing ("no results" as a 500): try plainer ones
            if baseline is None or baseline.status_code < 500:
                break
            params = [(key, honest) for key, _ in params]
            parsed = parsed._replace(query=urlencode(params, doseq=True))
            baseline = await self._get(client, urlunparse(parsed), headers)
        if baseline is None or baseline.status_code >= 500:
            return []
        base_len = len(baseline.content)
        out: list[dict[str, Any]] = []
        for i, (key, value) in enumerate(params):
            for op in _BYPASS_OPS:
                mutated = list(params)
                mutated[i] = (f"{key}{op}", value or "1")
                q = urlencode(mutated, doseq=True)
                resp = await self._get(client, urlunparse(parsed._replace(query=q)), headers)
                if resp is None or resp.status_code != 200:
                    continue
                if len(resp.content) >= max(32, int(base_len * _LEN_RATIO)) and len(resp.content) > base_len + 64:
                    out.append(_finding(
                        urlunparse(parsed._replace(query=q)), "GET", key, "filter bypass",
                        f"{key}{op} returned {len(resp.content)} bytes vs {base_len} for the honest value "
                        "— the Mongo query filter was neutralised by an operator.",
                        resp.text))
                    break
            for op in _ERROR_OPS:
                mutated = list(params)
                mutated[i] = (f"{key}{op}", "sleep(1)")
                q = urlencode(mutated, doseq=True)
                resp = await self._get(client, urlunparse(parsed._replace(query=q)), headers)
                if resp is not None and resp.status_code >= 500 and baseline.status_code < 500:
                    out.append(_finding(
                        urlunparse(parsed._replace(query=q)), "GET", key, "$where operator",
                        f"{key}{op} triggered HTTP {resp.status_code} where the honest value returned "
                        f"{baseline.status_code} — input reaches a Mongo query evaluator.",
                        f"HTTP {resp.status_code}"))
                    break
        return out

    async def _probe_login_bypass(self, client, base, raw_path, headers):
        """JSON auth-bypass: {user:..., pass:{$ne:null}} vs honest creds."""
        if self.budget <= 1:
            return []
        url = urljoin(base.rstrip("/") + "/", raw_path.lstrip("/"))
        honest = {"email": "fortknoxx-nosql@example.invalid", "password": "x",
                  "username": "fortknoxx-nosql@example.invalid"}
        inject = {"email": {"$ne": "x"}, "password": {"$ne": "x"},
                  "username": {"$ne": "x"}}
        try:
            self.budget -= 2
            r_base = await client.post(url, json=honest, headers=headers or None)
            r_inj = await client.post(url, json=inject, headers=headers or None)
        except Exception as exc:  # noqa: BLE001
            logger.debug("NoSqlProbe login probe failed for %s: %s", url, exc)
            return []
        # Bypass if the honest (bad) creds are rejected but the operator
        # payload is accepted / returns a token.
        base_ok = r_base.status_code < 400
        inj_ok = r_inj.status_code < 400 and any(
            k in r_inj.text.lower() for k in ("token", "authentication", "success", '"id"'))
        if inj_ok and not base_ok:
            return [_finding(
                url, "POST", "password", "authentication bypass",
                f"Login with {{'$ne': 'x'}} operators returned HTTP {r_inj.status_code} while honest bad "
                f"credentials returned {r_base.status_code} — authentication can be bypassed via NoSQL operators.",
                r_inj.text)]
        return []
