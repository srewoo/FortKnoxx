"""Passive header and CORS checks for live scans.

Each check reads one response and returns findings in the scan's finding
shape. They send at most one GET each and change nothing on the target.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)


def _check_security_headers(url: str, headers: dict[str, str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not headers:
        return findings
    required = {
        "content-security-policy": ("Missing Content-Security-Policy Header", "A05", "CWE-693"),
        "strict-transport-security": ("Missing Strict-Transport-Security Header", "A02", "CWE-319"),
        "x-frame-options": ("Missing X-Frame-Options Header", "A05", "CWE-1021"),
    }
    for hdr, (title, owasp, cwe) in required.items():
        if hdr not in headers:
            findings.append(
                {
                    "title": title,
                    "severity": "low",
                    "category": "security-headers",
                    "owasp_category": owasp,
                    "cwe": cwe,
                    "description": f"{url} is missing the {hdr} response header.",
                    "file_path": url,
                    "line_start": 1,
                    "line_end": 1,
                    "detected_by": "HeaderProbe",
                }
            )
    if (
        headers.get("access-control-allow-origin") == "*"
        and headers.get("access-control-allow-credentials") == "true"
    ):
        findings.append(
            {
                "title": "Overly Permissive CORS with Credentials",
                "severity": "high",
                "category": "cors-misconfiguration",
                "owasp_category": "A01",
                "cwe": "CWE-942",
                "description": f"{url} returns Access-Control-Allow-Origin: * with Allow-Credentials: true.",
                "file_path": url,
                "line_start": 1,
                "line_end": 1,
                "detected_by": "HeaderProbe",
            }
        )
    return findings


def page_findings(pages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the crawled pages show by themselves: forms without a CSRF token, passwords over HTTP."""
    findings: list[dict[str, Any]] = []
    for page in pages:
        url = page["url"]
        if page.get("missing_csrf_hint"):
            findings.append(_page_finding(
                url, "HTML Form Missing Visible CSRF Token", "medium", "csrf-missing-token", ("A01", "CWE-352"),
                f"Form on {url} has no visible CSRF token field.", "WSTG-SESS-05"))  # fmt: skip
        if page.get("has_password_input") and url.startswith("http://"):
            findings.append(_page_finding(
                url, "Password Form Served Over Cleartext HTTP", "high", "insecure-transport", ("A02", "CWE-319"),
                f"Login/password form on {url} is served over HTTP.", "WSTG-CRYP-01"))  # fmt: skip
    return findings


def _page_finding(
    url: str, title: str, severity: str, category: str, ids: tuple[str, str], description: str, wstg: str
) -> dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "category": category,
        "owasp_category": ids[0],
        "cwe": ids[1],
        "wstg_id": wstg,
        "description": description,
        "file_path": url,
        "line_start": 1,
        "line_end": 1,
        "detected_by": "PageCrawler",
    }


async def _check_cors_reflection(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> list[dict[str, Any]]:
    """Probe for arbitrary Origin reflection with credentials + SameSite=None."""
    evil_origin = "https://evil-cors-check.example"
    req_headers = {**(headers or {}), "Origin": evil_origin}
    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
    try:
        resp = await client.get(url, headers=req_headers)
    except Exception as exc:  # noqa: BLE001
        logger.debug("CORS reflection probe failed for %s: %s", url, exc)
        return []
    finally:
        if owns:
            await client.aclose()

    rh = {k.lower(): v for k, v in resp.headers.items()}
    acao = rh.get("access-control-allow-origin", "")
    acac = rh.get("access-control-allow-credentials", "").lower()
    if acao == evil_origin and acac == "true":
        samesite_note = (
            " with SameSite=None cookie" if "samesite=none" in rh.get("set-cookie", "").lower() else ""
        )
        return [
            {
                "title": f"Credentialed CORS Arbitrary Origin Reflection{samesite_note}",
                "severity": "high",
                "category": "cors-reflection",
                "owasp_category": "A01",
                "cwe": "CWE-942",
                "description": f"{url} reflects arbitrary Origin {evil_origin} with Access-Control-Allow-Credentials: true.",
                "file_path": url,
                "line_start": 1,
                "line_end": 1,
                "detected_by": "HeaderProbe",
            }
        ]
    return []
