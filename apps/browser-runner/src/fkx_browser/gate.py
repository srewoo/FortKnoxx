"""Every request a crawled page makes is decided here.

The crawl context can reach nothing itself (its proxy refuses everything), so
what is not sent from here is not sent at all. A write is recorded and dropped.
Interception misses some requests (shared workers, unload beacons); those hit
the refusing proxy.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from urllib.parse import parse_qsl, urljoin, urlsplit

import httpx
from playwright.async_api import BrowserContext, Error, Request, Route

from .events import Events
from .forward import Answer, send
from .limiter import Limiter
from .scan_contract import CrawlIdentity, CrawlJob, XssJob
from .steps import origin

_READS = frozenset({"GET", "HEAD", "OPTIONS"})
_ASSETS = frozenset({"script", "stylesheet", "image", "font"})
_STATIC = re.compile(r"\.(js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp)$", re.IGNORECASE)


def page_of(request: Request) -> str:
    try:
        return urlsplit(request.frame.url).path[:512]
    except Error:  # a worker's request belongs to no frame
        return ""


def body_shape(request: Request) -> tuple[str, dict[str, str]]:
    """Content type and field names with their types; never a value."""
    kind = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
    try:
        raw = request.post_data or ""
    except (Error, UnicodeDecodeError):
        return kind, {}
    if "json" in kind:
        try:
            doc = json.loads(raw)
        except ValueError:
            return kind, {}
        names = {bool: "boolean", int: "number", float: "number", str: "string", list: "array", dict: "object"}
        fields = {str(k)[:128]: names.get(type(v), "null") for k, v in doc.items()} if isinstance(doc, dict) else {}
        return kind, dict(list(fields.items())[:50])
    if kind == "application/x-www-form-urlencoded":
        return kind, {k[:128]: "string" for k, _ in parse_qsl(raw, keep_blank_values=True)[:50]}
    return kind, {}


class Gate:
    def __init__(self, job: CrawlJob | XssJob, client: httpx.AsyncClient, events: Events, limiter: Limiter) -> None:
        self.job, self.client, self.events, self.limiter = job, client, events, limiter
        self.target = origin(job.target_url)
        self.changes = re.compile(job.changes_state, re.IGNORECASE)
        self.blocked: Counter[str] = Counter()
        self.sent = 0
        self.addresses: set[tuple[str, str | None, tuple[str, ...]]] = set()  # pages that take parameters
        self.until = time.monotonic() + job.max_seconds
        self.trigger = "load"

    def spent(self) -> str | None:
        """The budget that ran out, if one did."""
        if self.sent >= self.job.max_requests:
            return "max_requests"
        if time.monotonic() >= self.until:
            return "max_seconds"
        return "target_lost" if self.limiter.lost else None

    def openable(self, url: str) -> bool:
        try:
            parts, place = urlsplit(url), origin(url)
        except ValueError:  # not an address, such as "http://host:99999/"
            return False
        address = parts.path + (f"?{parts.query}" if parts.query else "") + (f"#{parts.fragment}" if parts.fragment else "")
        excluded = any(parts.path.startswith(p) for p in self.job.exclude_paths)
        return place == self.target and not excluded and not self.changes.search(address)

    def _record(self, identity: str, request: Request, held: str | None, status: int | None = None) -> None:
        parts = urlsplit(request.url)
        kind, fields = body_shape(request)
        self.events.request(
            identity=identity, method=request.method, path=parts.path[:512] or "/",
            query_names=sorted({k[:128] for k, _ in parse_qsl(parts.query, keep_blank_values=True)})[:50],
            header_names=sorted(k[:128] for k in request.headers)[:50], body_type=kind[:128], body_fields=fields,
            trigger=self.trigger, held=held, status=status, page=page_of(request))  # fmt: skip

    def _refusal(self, request: Request) -> str | None:
        asset = request.resource_type in _ASSETS and _STATIC.search(urlsplit(request.url).path)
        if not asset and not self.openable(request.url):
            return "side_effect_name"
        return None if request.method in _READS else "write"

    async def handle(self, identity: CrawlIdentity, context: BrowserContext, route: Route) -> None:
        request = route.request
        try:
            if origin(request.url) != self.target:
                self.blocked[origin(request.url)[1]] += 1
                await route.abort()
            elif held := self._refusal(request):
                self._record(identity.name, request, held)
                await route.abort()
            elif self.spent():
                await route.abort()
            else:
                await self._pass(identity, context, route, request)
        except Error:  # the page moved on while its request was being answered
            return

    async def _outgoing(self, identity: CrawlIdentity, context: BrowserContext, request: Request,
                        url: str) -> dict[str, str]:  # fmt: skip
        headers = {k: v for k, v in request.headers.items() if k.lower() not in ("cookie", "host", "accept-encoding")}
        headers |= identity.headers
        headers["X-FortKnoxx-Scan"] = self.job.user_agent_suffix.rpartition("/")[2] or "crawl"
        cookies = "; ".join(f"{c['name']}={c['value']}" for c in await context.cookies(url))
        return {**headers, "cookie": cookies} if cookies else headers

    async def _fetch(self, identity: CrawlIdentity, context: BrowserContext, request: Request, url: str) -> Answer:
        await self.limiter.wait()
        self.sent += 1
        try:
            answer = await send(self.client, request.method, url, await self._outgoing(identity, context, request, url))
        except httpx.HTTPError:
            self.limiter.failed()
            raise
        self.limiter.answered(answer.status)
        return answer

    async def _pass(self, identity: CrawlIdentity, context: BrowserContext, route: Route, request: Request) -> None:
        url = request.url.partition("#")[0]
        try:
            answer = await self._fetch(identity, context, request, url)
            self._record(identity.name, request, None, answer.status)
            for _hop in range(5):
                location = answer.headers.get("location")
                if not (300 <= answer.status < 400 and location):
                    break
                url = urljoin(url, location)
                if not self.openable(url):  # a redirect is held to the same rules as a link
                    self.blocked.update([place[1]] if (place := origin(url)) != self.target else [])
                    return await route.abort()
                if request.resource_type == "document":
                    return await self._move(route, answer, url)
                answer = await self._fetch(identity, context, request, url)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):  # a redirect can name no address at all
            return await route.abort()
        if 300 <= answer.status < 400:
            return await route.abort()  # Chromium would follow it without asking
        await route.fulfill(status=answer.status, headers=answer.headers, body=answer.body)

    async def _move(self, route: Route, answer: Answer, url: str) -> None:
        """A redirected document becomes a page that goes there, so the next request is decided too."""
        target = json.dumps(url).replace("<", "\\u003c")
        headers = {"content-type": "text/html"}
        if cookie := answer.headers.get("set-cookie"):
            headers["set-cookie"] = cookie
        await route.fulfill(status=200, headers=headers, body=f"<script>location.replace({target})</script>")
