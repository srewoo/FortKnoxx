"""Visit the application as each identity and record the requests its pages make."""

from __future__ import annotations

import re
from collections import deque
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from playwright.async_api import Browser, BrowserContext, Error, Page

from . import actions
from .browser import BrowserUnavailable, launched, new_context
from .events import Events
from .forward import sender
from .gate import Gate
from .limiter import Limiter
from .login import sign_in
from .proxy import PinningProxy
from .scan_contract import CrawlIdentity, CrawlJob
from .steps import settle

_HOOKS = """for (const name of ['pushState', 'replaceState']) {
  const original = history[name];
  history[name] = function (...a) { original.apply(this, a); window.__fkxRoute && window.__fkxRoute(location.href); };
}
addEventListener('hashchange', () => window.__fkxRoute && window.__fkxRoute(location.href));"""
_IDS = re.compile(r"(?<=/)(\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{24})(?=/|$)")


def state_key(url: str) -> str:
    """Two addresses that differ only in ids or query values show the same screen."""
    parts = urlsplit(url)
    names = sorted(p.partition("=")[0] for p in parts.query.split("&") if p)
    fragment = _IDS.sub("{id}", parts.fragment.partition("?")[0])
    return f"{_IDS.sub('{id}', parts.path)}?{'&'.join(names)}#{fragment}"


def address_of(url: str) -> tuple[str, str | None, tuple[str, ...]] | None:
    """Where a page takes parameters, by name only: values may be secrets."""
    parts = urlsplit(url)
    route, _, query = parts.fragment.partition("?")
    in_hash = bool(query)
    names = sorted({p.partition("=")[0] for p in (query if in_hash else parts.query).split("&") if p})
    if not names:
        return None
    return parts.path[:512] or "/", route[:512] if in_hash else None, tuple(n[:128] for n in names)[:20]


class Frontier:
    """What to open next: what the pages lead to first, then the addresses the scan already knew.

    Most known addresses are API endpoints. Opened first, they would use up the budget and show no page.
    """

    def __init__(self, gate: Gate) -> None:
        self.gate, self.seen = gate, set()
        self.queue: deque[tuple[str, int]] = deque()
        self.known: deque[str] = deque()

    def next(self) -> tuple[str, int] | None:
        while not self.queue and self.known:
            self.add(self.known.popleft(), 0)  # dropped when a page already led there
        return self.queue.popleft() if self.queue else None

    def add(self, url: str, depth: int) -> None:
        try:
            key = state_key(url)
        except ValueError:  # a page can hold a link that is no address at all
            return
        if key not in self.seen and depth <= self.gate.job.max_depth and self.gate.openable(url):
            self.seen.add(key)
            self.queue.append((url, depth))


async def _visit(page: Page, gate: Gate, frontier: Frontier, url: str, depth: int, clicks: list[int]) -> bool:
    gate.trigger = "load"
    try:
        response = await page.goto(url, wait_until="domcontentloaded", timeout=15_000)
    except Error:
        return False
    await settle(page, quiet_ms=400, limit_ms=5000)
    found = await actions.links(page)
    if gate.job.click and clicks[0] > 0:
        gate.trigger = "click"
        words = re.compile(f"{gate.job.side_effect_words}|{gate.job.changes_state}", re.IGNORECASE)
        clicks[0] -= await actions.press_controls(page, words, clicks[0])
        found += await actions.links(page)
    for link in found:
        frontier.add(link, depth + 1)
    return response is None or response.status < 400  # None: only the fragment changed


async def _walk(context: BrowserContext, gate: Gate, limit: int, anonymous: bool) -> dict[str, object]:
    """One identity's pages. ``limit``: its share of the page budget."""
    frontier = Frontier(gate)
    await context.expose_binding("__fkxRoute", lambda _src, url: frontier.add(str(url), 1))
    await context.add_init_script(_HOOKS)
    frontier.add(gate.job.target_url, 0)
    frontier.known.extend(urljoin(gate.job.target_url, seed) for seed in gate.job.seeds)
    page = await context.new_page()
    pages, loaded, stopped, clicks = 0, False, None, [gate.job.max_clicks]
    while (following := frontier.next()) and not (stopped := gate.spent()):
        if pages >= limit:
            stopped = "max_pages"
            break
        url, depth = following
        loaded = await _visit(page, gate, frontier, url, depth, clicks) or loaded
        pages += 1
        if anonymous and len(gate.addresses) < 200 and (address := address_of(url)):
            gate.addresses.add(address)  # the script proof runs as a visitor
    if not stopped and clicks[0] <= 0 and gate.job.click:
        stopped = "max_clicks"
    return {"loaded": loaded, "pages": pages, "stopped_by": stopped or gate.spent()}


async def _signed_in(
    browser: Browser, identity: CrawlIdentity
) -> tuple[CrawlIdentity, dict | None, str | None, int | None]:
    """``(identity with its headers, storage state, why not, code period used)`` for a browser-login user."""
    login = identity.login
    async with PinningProxy({(p.host, p.port): p.ip for p in login.pins}) as proxy:
        context = await new_context(browser, login.user_agent_suffix, proxy={"server": proxy.url})
        try:
            result = await sign_in(context, login, proxy)
            if result.outcome != "ok":
                return identity, None, result.outcome, result.code_period
            state = await context.storage_state()
        finally:
            await context.close()
    headers = {**identity.headers, **result.headers}
    return identity.model_copy(update={"headers": headers}), state, None, result.code_period


async def _as_identity(browser: Browser, gate: Gate, identity: CrawlIdentity, deny: str, limit: int) -> dict:
    state, summary = None, {"name": identity.name, "ui_signed_in": "unknown", "reason": None}
    if identity.login:
        identity, state, why, summary["code_period"] = await _signed_in(browser, identity)
        summary["ui_signed_in"] = "no" if why else "yes"
        if why:
            return summary | {"reason": why, "loaded": False, "pages": 0, "routes": 0, "stopped_by": None}
    extra = {"proxy": {"server": deny}} | ({"storage_state": state} if state else {})
    context = await new_context(browser, gate.job.user_agent_suffix, **extra)
    try:
        if identity.cookies:
            await context.add_cookies(
                [{"name": c.name, "value": c.value, "url": gate.job.target_url} for c in identity.cookies])
        await context.route("**/*", lambda route: gate.handle(identity, context, route))
        await context.route_web_socket("**/*", lambda _socket: None)  # never connected to the server
        walked = await _walk(context, gate, limit, identity.name == "anonymous")
    finally:
        await context.close()
    return summary | walked | {"routes": gate.events.routes[identity.name]}


async def run_crawl(job: CrawlJob, job_dir: Path) -> None:
    events = Events(job_dir)
    pins = {(pin.host, pin.port): pin.ip for pin in job.pins}
    reports, failure, sandboxed = [], None, False
    async with PinningProxy(pins) as out, PinningProxy() as deny:
        async with sender(out.url) as client:
            gate = Gate(job, client, events, Limiter(job.requests_per_s))
            try:
                async with launched(deny.url) as browser:
                    sandboxed = True
                    for position, identity in enumerate(job.identities):
                        share = (job.max_pages - sum(r["pages"] for r in reports)) // (len(job.identities) - position)
                        reports.append(await _as_identity(browser, gate, identity, deny.url, max(1, share)))
            except BrowserUnavailable as exc:
                failure = exc.outcome
            except Error:
                failure = "crashed"
    events.done(sandboxed=sandboxed, failure=failure, identities=reports,
                addresses=[{"path": p, "hash_path": h, "params": list(n)} for p, h, n in sorted(gate.addresses, key=repr)],
                blocked_hosts=dict(gate.blocked.most_common(50)), unrouted_blocked=sum(deny.blocked.values()))  # fmt: skip
