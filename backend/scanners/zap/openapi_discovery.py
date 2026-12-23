"""Auto-detect OpenAPI/Swagger specs on a running target.

We probe a small list of well-known paths in parallel and return the
first one that responds with a 200 + a JSON/YAML body that looks like a
spec (has ``openapi`` or ``swagger`` at the top level).

This eliminates the need for the user to hand-supply ``api_spec_path``
in the common case.
"""

from __future__ import annotations

import asyncio
import logging
from urllib.parse import urljoin, urlparse

import httpx

logger = logging.getLogger(__name__)

CANDIDATE_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/swagger/v1/swagger.json",
    "/openapi.yaml",
    "/swagger.yaml",
)


def is_openapi_document(body: str) -> bool:
    """True only for a parsed OpenAPI/Swagger document.

    A substring sniff accepted Swagger-UI HTML pages (which mention
    "swagger"), and the scanner then tried to load HTML as a spec.
    """
    if not body or body.lstrip().startswith("<"):
        return False
    try:
        import json

        doc = json.loads(body)
    except ValueError:
        try:
            import yaml

            doc = yaml.safe_load(body)
        except Exception:  # noqa: BLE001 — any parse failure means "not a spec"
            return False
    return isinstance(doc, dict) and isinstance(doc.get("openapi") or doc.get("swagger"), (str, int, float))


def _looks_like_spec(content_type: str, body: str) -> bool:  # kept for callers/tests
    return is_openapi_document(body)


async def _probe(client: httpx.AsyncClient, base_url: str, path: str) -> str | None:
    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
    try:
        resp = await client.get(url, timeout=4.0, follow_redirects=True)
    except (httpx.HTTPError, httpx.InvalidURL):
        return None
    if resp.status_code != 200:
        return None
    if _looks_like_spec(resp.headers.get("content-type", ""), resp.text):
        return str(resp.url)
    return None


_MAX_SPEC_BYTES = 5_000_000


async def fetch_retargeted(spec_url: str | None, target_url: str) -> str | None:
    """The application's own API description, rewritten so every operation points at the target.

    ZAP resolves a description without an absolute server against the description's own address
    (``/openapi.json/users``), and one that names another host would take the scan off the target.
    """
    from services.api_specs import retarget_text

    if not spec_url or urlparse(spec_url)[:2] != urlparse(target_url)[:2]:
        return None
    body = bytearray()
    try:
        async with httpx.AsyncClient(timeout=15.0) as client, client.stream("GET", spec_url) as resp:
            if resp.status_code != 200:
                return None
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > _MAX_SPEC_BYTES:
                    logger.warning("API description at %s is over %d bytes: not handed to ZAP", spec_url, _MAX_SPEC_BYTES)
                    return None
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        logger.warning("API description at %s could not be fetched: %s", spec_url, type(exc).__name__)
        return None
    return retarget_text(body.decode(errors="replace"), target_url)


async def discover_openapi_spec_url(target_url: str, *, timeout: float = 8.0) -> str | None:
    """Probe ``CANDIDATE_PATHS`` in parallel and return the first hit."""
    if not target_url:
        return None

    async with httpx.AsyncClient(timeout=timeout) as client:
        tasks = [
            asyncio.create_task(_probe(client, target_url, p))
            for p in CANDIDATE_PATHS
        ]
        try:
            for completed in asyncio.as_completed(tasks, timeout=timeout):
                if (found := await completed):
                    for t in tasks:
                        if not t.done():
                            t.cancel()
                    logger.info("OpenAPI spec discovered at %s", found)
                    return found
        except TimeoutError:
            logger.info("OpenAPI auto-discovery timed out for %s", target_url)
    return None
