"""Target discovery for live scans.

Split out of ``dast_orchestrator`` so the orchestrator holds the scan's
sequence and the stop control, and this module holds what it means to look at
a target: crawl same-origin pages and find GraphQL and OpenAPI surfaces.
Nothing here decides a scan's outcome; it returns observations.
"""

from __future__ import annotations

import asyncio
import html
import logging
import re
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import httpx

from engines.api_testing.safe_get import is_safe_to_open
from engines.payloads.contextual_selector import detect_tech_stack
from scanners.zap.openapi_discovery import is_openapi_document
from services.target_guard import validate_target_url

logger = logging.getLogger(__name__)


_GRAPHQL_CANDIDATES = ("/graphql", "/api/graphql", "/v1/graphql")
_OPENAPI_CANDIDATES = (
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/v3/api-docs",
    "/api-docs/swagger.json",
)
_HREF_RE = re.compile(r'(?:href|action)=["\']([^"\'#]+)["\']', re.IGNORECASE)
_NUMERIC_SEG_RE = re.compile(r"/\d+(?=/|$)")


_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_METHOD_RE = re.compile(r"method\s*=\s*[\"']?\s*(\w+)", re.IGNORECASE)
_CSRF_FIELD_RE = re.compile(r"csrf|xsrf|authenticity_token|__requestverificationtoken|_token", re.IGNORECASE)


_INPUT_NAME_RE = re.compile(
    r"<(?:input|select|textarea)\b[^>]*\bname\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE
)


def _get_form_endpoints(page_url: str, html_text: str) -> list[str]:
    """Synthesize ``action?field=1&...`` URLs for each GET form on the page.

    GET search/filter forms are a prime NoSQL/SQLi sink, but the crawler
    never submits them, so their parameterised URL is otherwise never tested.
    """
    urls: list[str] = []
    for attrs, body in _FORM_RE.findall(html_text):
        method = _METHOD_RE.search(attrs)
        if method and method.group(1).lower() != "get":
            continue  # POST forms are covered elsewhere
        action = re.search(r"action\s*=\s*[\"']([^\"'#]+)[\"']", attrs, re.IGNORECASE)
        target = urljoin(page_url, action.group(1)) if action else page_url
        names = [n for n in dict.fromkeys(_INPUT_NAME_RE.findall(body)) if n]
        if names:
            urls.append(f"{target}?{urlencode({n: '1' for n in names})}")
    return urls


def _post_form_without_csrf_token(html_text: str) -> bool:
    """True when a state-changing (POST) form carries no anti-CSRF field.

    GET forms (search/filter) change no state, so they need no token;
    the old page-wide substring check flagged them and missed real POST
    forms whenever the word "csrf" appeared anywhere else on the page.
    """
    for attrs, body in _FORM_RE.findall(html_text):
        method = _METHOD_RE.search(attrs)
        if method and method.group(1).lower() == "post" and not _CSRF_FIELD_RE.search(body):
            return True
    return False


def _normalize_url_pattern(url: str) -> str:
    """Collapse numeric path IDs and query values so paginated/ID routes crawl once."""
    parsed = urlparse(url)
    norm_path = _NUMERIC_SEG_RE.sub("/*", parsed.path or "/")
    if parsed.query:
        keys = sorted(parse_qs(parsed.query, keep_blank_values=True).keys())
        norm_query = "&".join(f"{k}=*" for k in keys)
        return f"{parsed.scheme}://{parsed.netloc.lower()}{norm_path}?{norm_query}"
    return f"{parsed.scheme}://{parsed.netloc.lower()}{norm_path}"


async def crawl_same_origin(
    base_url: str,
    *,
    max_pages: int = 100,
    concurrency: int = 10,
    headers: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> list[dict[str, Any]]:
    """Bounded concurrent same-origin BFS crawl with URL-pattern deduplication."""
    origin_netloc = urlparse(base_url).netloc.lower()
    frontier: list[str] = [base_url]
    seen_patterns: set[str] = {_normalize_url_pattern(base_url)}
    pages: list[dict[str, Any]] = []
    sem = asyncio.Semaphore(max(1, concurrency))

    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
    try:
        while frontier and len(pages) < max_pages:
            remaining = max_pages - len(pages)
            batch = frontier[:remaining]
            frontier = frontier[remaining:]

            async def _fetch(url: str) -> tuple[str, httpx.Response | None]:
                async with sem:
                    try:
                        return url, await client.get(url, headers=headers)
                    except Exception as exc:  # noqa: BLE001
                        logger.debug("Crawl failed for %s: %s", url, exc)
                        return url, None

            responses = await asyncio.gather(*(_fetch(u) for u in batch))
            for current, resp in responses:
                if resp is None:
                    continue
                body_lower = resp.text.lower()
                pages.append(
                    {
                        "url": current,
                        "status_code": resp.status_code,
                        "headers": {k.lower(): v for k, v in resp.headers.items()},
                        "has_form": "<form" in body_lower,
                        "has_password_input": 'type="password"' in body_lower
                        or "type='password'" in body_lower,
                        "missing_csrf_hint": _post_form_without_csrf_token(resp.text),
                        # GET forms become query-param endpoints the NoSQL probe can fuzz.
                        "get_form_urls": _get_form_endpoints(current, resp.text),
                    }
                )
                if "text/html" in resp.headers.get("content-type", "").lower():
                    for raw_link in _HREF_RE.findall(resp.text):
                        cleaned_link = html.unescape(raw_link).strip()
                        if cleaned_link.startswith(("mailto:", "javascript:", "data:")):
                            continue
                        nxt = urljoin(current, cleaned_link).split("#")[0]
                        parsed = urlparse(nxt)
                        if (
                            parsed.scheme in {"http", "https"}
                            and parsed.netloc.lower() == origin_netloc
                            and is_safe_to_open(f"{parsed.path}?{parsed.query}")
                            and not any(
                                nxt.lower().endswith(ext)
                                for ext in (".css", ".js", ".png", ".jpg", ".gif", ".ico", ".svg")
                            )
                        ):
                            pat = _normalize_url_pattern(nxt)
                            if pat not in seen_patterns:
                                seen_patterns.add(pat)
                                frontier.append(nxt)
    finally:
        if owns:
            await client.aclose()
    return pages


async def discover_endpoints(
    base_url: str,
    *,
    allow_private: bool = False,
    headers: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Probe common GraphQL/OpenAPI paths and fingerprint target tech stack."""
    verified = validate_target_url(base_url, allow_private=allow_private)
    graphql_urls: list[str] = []
    openapi_urls: list[str] = []
    tech_stack: set[str] = {"web", "api"}
    root_headers: dict[str, str] = {}

    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, follow_redirects=True)
    try:
        try:
            root_resp = await client.get(verified, headers=headers)
            root_headers = {k.lower(): v for k, v in root_resp.headers.items()}
            tech_stack = detect_tech_stack(headers=root_headers, body=root_resp.text[:3000])
        except Exception as exc:  # noqa: BLE001
            logger.debug("Root probe failed for %s: %s", verified, exc)

        for path in _GRAPHQL_CANDIDATES:
            candidate = urljoin(verified.rstrip("/") + "/", path.lstrip("/"))
            try:
                r = await client.post(candidate, json={"query": "{ __typename }"}, headers=headers)
                if r.status_code == 200 and _is_graphql_response(r):
                    graphql_urls.append(candidate)
            except Exception as exc:  # noqa: BLE001
                logger.debug("GraphQL probe failed for %s: %s", candidate, exc)

        for path in _OPENAPI_CANDIDATES:
            candidate = urljoin(verified.rstrip("/") + "/", path.lstrip("/"))
            try:
                r = await client.get(candidate, headers=headers)
                if r.status_code == 200 and is_openapi_document(r.text):
                    openapi_urls.append(candidate)
            except Exception as exc:  # noqa: BLE001
                logger.debug("OpenAPI probe failed for %s: %s", candidate, exc)
    finally:
        if owns:
            await client.aclose()

    return {
        "base_url": verified,
        "graphql_urls": graphql_urls,
        "openapi_urls": openapi_urls,
        "tech_stack": sorted(tech_stack),
        "root_headers": root_headers,
    }


def _is_graphql_response(resp: httpx.Response) -> bool:
    """A GraphQL reply is a JSON object with ``data`` or ``errors``.

    Substring checks matched SPA catch-all pages (any HTML mentioning
    "data"), inventing GraphQL endpoints that then produced false IDORs.
    """
    try:
        body = resp.json()
    except ValueError:
        return False
    return isinstance(body, dict) and ("data" in body or "errors" in body)


def _build_auth_headers(auth_config: dict[str, Any] | None) -> dict[str, str]:
    if not auth_config:
        return {}
    headers: dict[str, str] = {}
    if auth_config.get("bearer_token"):
        headers["Authorization"] = f"Bearer {auth_config['bearer_token']}"
    if auth_config.get("cookie"):
        headers["Cookie"] = str(auth_config["cookie"])
    if isinstance(auth_config.get("headers"), dict):
        headers.update({str(k): str(v) for k, v in auth_config["headers"].items()})
    return headers


async def _harvest_templates(
    target_url: str, headers: dict[str, str], http_client: httpx.AsyncClient | None
) -> list[str]:
    from engines.specialized.endpoint_harvest import harvest_api_templates

    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=15.0, follow_redirects=True)
    try:
        return await harvest_api_templates(target_url, client=client, headers=headers or None)
    finally:
        if owns:
            await client.aclose()


def _seed_urls(target_url: str, templates: list[str]) -> list[str]:
    """Concrete URLs (``{id}`` -> 1) for ZAP to request and then attack."""
    base = target_url.rstrip("/")
    return [f"{base}{t.replace('{id}', '1')}" for t in templates]
