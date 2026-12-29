"""Load a page with a payload in one parameter and see whether injected script runs.

This only observes; the backend decides. Every request goes through the crawl's
gate, so a payload's page can write nothing and reach no other host.
"""

from __future__ import annotations

import secrets
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit

from playwright.async_api import BrowserContext, Error

from .browser import BrowserUnavailable, launched, new_context
from .events import Events
from .forward import sender
from .gate import Gate
from .limiter import Limiter
from .proxy import PinningProxy
from .scan_contract import Candidate, CrawlIdentity, XssJob
from .steps import settle

_WATCH = "addEventListener('securitypolicyviolation', () => { window.__fkxBlocked = true; });"


def build_url(target: str, candidate: Candidate, value: str, param: str) -> str:
    """``value`` in ``param``; a different parameter than the tested one leaves that one inert."""
    pairs = {candidate.param: "1", param: value}
    base = urljoin(target, candidate.path)
    if candidate.hash_path is not None:
        return f"{base}#{candidate.hash_path}?{urlencode(pairs, quote_via=quote)}"
    kept = [(k, v) for k, v in parse_qsl(urlsplit(base).query) if k not in pairs]
    return f"{base.partition('?')[0]}?{urlencode([*kept, *pairs.items()], quote_via=quote)}"


class Prober:
    def __init__(self, job: XssJob, context: BrowserContext, gate: Gate) -> None:
        self.job, self.context, self.gate = job, context, gate
        self.fired: set[str] = set()

    async def load(self, url: str, look_for: str = "") -> dict[str, bool]:
        """A fresh page each time: a change of fragment alone would not load anything."""
        page = await self.context.new_page()
        seen = {"loaded": False, "present": False, "blocked": False}
        try:
            response = await page.goto(url, wait_until="load", timeout=15_000)
            await settle(page, quiet_ms=300, limit_ms=3000)
            seen["loaded"] = response is not None and response.status < 500
            seen["present"] = bool(look_for) and look_for in await page.content()
            seen["blocked"] = bool(await page.evaluate("() => window.__fkxBlocked === true"))
        except Error:
            pass
        finally:
            await page.close()
        return seen

    async def attempt(self, candidate: Candidate, variant: str, param: str) -> dict[str, object]:
        nonce = secrets.token_hex(8)
        payload = variant.replace("{call}", f"{self.job.binding}('{nonce}')")
        url = build_url(self.job.target_url, candidate, payload, param)
        seen = await self.load(url)
        return {"loaded": seen["loaded"], "fired": nonce in self.fired, "blocked": seen["blocked"],
                "url": url[:2048]}  # fmt: skip

    async def probe(self, candidate: Candidate) -> dict[str, object]:
        canary = f"fkx{secrets.token_hex(6)}"
        first = await self.load(build_url(self.job.target_url, candidate, canary, candidate.param), canary)
        result = {"id": candidate.id, "canary_loaded": first["loaded"], "reflected": first["present"],
                  "variant": None, "control": None, "attacks": [], "csp_blocked": False}  # fmt: skip
        if not first["present"]:
            return result
        for index, variant in enumerate(self.job.variants):
            tried = await self.attempt(candidate, variant, candidate.param)
            result["csp_blocked"] = result["csp_blocked"] or tried["blocked"]
            if tried["fired"]:
                result["variant"] = index
                unread = f"fkx{secrets.token_hex(4)}"
                result["control"] = await self.attempt(candidate, variant, unread)
                result["attacks"] = [await self.attempt(candidate, variant, candidate.param) for _ in range(2)]
                break
        return result


async def _probe_all(job: XssJob, context: BrowserContext, gate: Gate, events: Events) -> None:
    prober = Prober(job, context, gate)
    visitor = CrawlIdentity(name="anonymous")
    await context.expose_binding(job.binding, lambda _source, nonce: prober.fired.add(str(nonce)))
    await context.add_init_script(_WATCH)
    await context.route("**/*", lambda route: gate.handle(visitor, context, route))
    await context.route_web_socket("**/*", lambda _socket: None)
    for candidate in job.candidates:
        if gate.spent():
            break
        events.observation(**await prober.probe(candidate))


async def run_xss(job: XssJob, job_dir: Path) -> None:
    events = Events(job_dir)
    pins = {(pin.host, pin.port): pin.ip for pin in job.pins}
    failure, sandboxed, stopped = None, False, None
    async with PinningProxy(pins) as out, PinningProxy() as deny:
        async with sender(out.url) as client:
            gate = Gate(job, client, events, Limiter(job.requests_per_s))
            try:
                async with launched(deny.url) as browser:
                    sandboxed = True
                    context = await new_context(browser, job.user_agent_suffix, proxy={"server": deny.url})
                    await _probe_all(job, context, gate, events)
                    stopped = gate.spent()
            except BrowserUnavailable as exc:
                failure = exc.outcome
            except Error:
                failure = "crashed"
    events.done(sandboxed=sandboxed, failure=failure, stopped_by=stopped)
