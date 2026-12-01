"""Multi-role & unauthenticated differential prober (catches unauth APIs & cross-tenant IDORs)."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urljoin

import httpx

from services.target_guard import validate_target_url

logger = logging.getLogger(__name__)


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


class MultiRoleProber:
    """Replays GET probes across anonymous, primary-tenant, and secondary-tenant sessions."""

    def __init__(self, *, allow_private: bool = False, timeout_s: float = 10.0) -> None:
        self.allow_private = allow_private
        self.timeout_s = timeout_s

    async def probe(
        self,
        base_url: str,
        *,
        paths: list[str],
        primary_auth: dict[str, Any] | None = None,
        secondary_auth: dict[str, Any] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> list[dict[str, Any]]:
        verified_base = validate_target_url(base_url, allow_private=self.allow_private)
        if not paths:
            return []

        findings: list[dict[str, Any]] = []
        owns = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self.timeout_s, follow_redirects=False)
        try:
            p_hdrs = _auth_headers(primary_auth)
            s_hdrs = _auth_headers(secondary_auth)

            for raw_path in paths:
                target = urljoin(verified_base.rstrip("/") + "/", raw_path.lstrip("/"))
                try:
                    anon_resp = await client.get(target)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("MultiRoleProber anon request failed for %s: %s", target, exc)
                    continue

                if p_hdrs and anon_resp.status_code == 200 and len(anon_resp.text.strip()) > 2:
                    findings.append(
                        {
                            "title": "Unauthenticated Access to Protected Endpoint",
                            "severity": "high",
                            "category": "unauthenticated-access",
                            "owasp_category": "A01",
                            "cwe": "CWE-306",
                            "description": f"Endpoint {target} returned HTTP 200 with body without authentication.",
                            "file_path": target,
                            "line_start": 1,
                            "line_end": 1,
                            "detected_by": "MultiRoleProber",
                        }
                    )

                if p_hdrs and s_hdrs:
                    try:
                        p_resp = await client.get(target, headers=p_hdrs)
                        s_resp = await client.get(target, headers=s_hdrs)
                        if (
                            p_resp.status_code == 200
                            and s_resp.status_code == 200
                            and len(s_resp.text.strip()) > 2
                            and p_resp.text == s_resp.text
                        ):
                            findings.append(
                                {
                                    "title": "Potential Cross-Tenant Access / Missing Authorization",
                                    "severity": "high",
                                    "category": "cross-tenant-idor",
                                    "owasp_category": "A01",
                                    "cwe": "CWE-639",
                                    "description": (
                                        f"Endpoint {target} returned identical 200 payload for primary "
                                        "and secondary tenant sessions."
                                    ),
                                    "file_path": target,
                                    "line_start": 1,
                                    "line_end": 1,
                                    "detected_by": "MultiRoleProber",
                                }
                            )
                    except Exception as exc:  # noqa: BLE001
                        logger.debug("MultiRoleProber differential check failed for %s: %s", target, exc)
        finally:
            if owns:
                await client.aclose()

        return findings
