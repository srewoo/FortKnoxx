"""Harvest API endpoint templates from a live single-page app.

SPAs keep their API surface in JavaScript bundles, not in crawlable
links, so an HTML crawler finds no endpoints to authorise-test. This
pulls same-origin script bundles referenced by the landing page and
extracts string / template-literal paths under API-looking prefixes:

    "/api/Cards"                -> /api/Cards, /api/Cards/{id}
    `/rest/basket/${e}`         -> /rest/basket/{id}

Only GET probing uses these, and paths whose names suggest a side effect
on GET (logout, delete, reset, checkout, apply...) are dropped.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urljoin, urlparse

import httpx

logger = logging.getLogger(__name__)

_SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']([^\"']+\.js)[\"']", re.IGNORECASE)
# A path starts right after a quote, or after a host prefix inside a
# template literal (`${this.host}/rest/basket/${id}`), and ends at a quote.
_API_PATH = re.compile(r"(?:[\"'`]|\})(/(?:api|rest|v\d+)/[A-Za-z0-9_\-./${}]*)[\"'`]")
_TEMPLATE_VAR = re.compile(r"\$\{[^}]*\}")
_UNSAFE_ON_GET = re.compile(
    r"logout|signout|delete|remove|reset|checkout|apply|coupon|pay|transfer|erase|"
    r"upload|import|captcha|chatbot|notification|continue-code|web3|admin",
    re.IGNORECASE,
)
_MAX_BUNDLES = 12
_MAX_BUNDLE_BYTES = 8_000_000
_MAX_TEMPLATES = 120


def extract_templates(js_source: str) -> set[str]:
    """API path templates found in one JavaScript source."""
    found: set[str] = set()
    for raw in _API_PATH.findall(js_source):
        path = _TEMPLATE_VAR.sub("{id}", raw).rstrip("/")
        if "{id}" in path:
            path = path[: path.index("{id}") + len("{id}")]  # drop sub-actions after the id
        if not path or _UNSAFE_ON_GET.search(path) or "//" in path or path.count("{id}") > 1:
            continue
        found.add(path)
        if "{id}" not in path and path.count("/") <= 3:
            found.add(f"{path}/{{id}}")  # REST collection -> item
    return found


async def harvest_api_templates(
    base_url: str,
    *,
    landing_html: str | None = None,
    client: httpx.AsyncClient,
    headers: dict[str, str] | None = None,
) -> list[str]:
    origin = urlparse(base_url).netloc.lower()
    if landing_html is None:
        try:
            landing_html = (await client.get(base_url, headers=headers)).text
        except httpx.HTTPError as exc:
            logger.warning("Endpoint harvest: landing page fetch failed: %s", exc)
            return []
    templates: set[str] = set()
    bundles = [urljoin(base_url, src) for src in _SCRIPT_SRC.findall(landing_html)]
    for url in [u for u in bundles if urlparse(u).netloc.lower() == origin][:_MAX_BUNDLES]:
        try:
            resp = await client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            logger.debug("Endpoint harvest: bundle %s failed: %s", url, exc)
            continue
        if resp.status_code == 200 and len(resp.content) <= _MAX_BUNDLE_BYTES:
            templates |= extract_templates(resp.text)
    result = sorted(templates)[:_MAX_TEMPLATES]
    logger.info("Endpoint harvest: %d API templates from %d bundles", len(result), len(bundles))
    return result
