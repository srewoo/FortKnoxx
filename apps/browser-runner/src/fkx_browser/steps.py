"""Run the typed login steps, or the one-screen heuristic when none are given.

Nothing is typed or clicked in a document whose origin is not the login page's
or a listed identity provider's: a password must not follow a redirect.
"""

from __future__ import annotations

import asyncio
import time
from urllib.parse import urlsplit

from playwright.async_api import ElementHandle, Error, Page

from .contract import LoginJob, Step

_PASSWORD = "input[type=password]"
_USERNAME = (
    "input[autocomplete='username']", "input[type='email']",
    "form:has(input[type=password]) input[type='text']", "form:has(input[type=password]) input:not([type])",
)  # fmt: skip


class Stop(Exception):
    """The flow cannot go on; ``outcome`` says why."""

    def __init__(self, outcome: str, step_index: int | None = None, action: str | None = None) -> None:
        super().__init__(outcome)
        self.outcome, self.step_index, self.action = outcome, step_index, action


def origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    return parts.scheme, (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80)


def may_type(job: LoginJob, url: str) -> bool:
    """The login page's origin, or a listed identity provider with the same or a stronger scheme."""
    scheme, host, port = origin(url)
    login = origin(job.login_url)
    if (scheme, host, port) == login:
        return True
    identity = {(pin.host.lower(), pin.port) for pin in job.pins if pin.kind == "identity"}
    return (host, port) in identity and (scheme == "https" or login[0] == "http")


async def _current_code(job: LoginJob) -> tuple[int, str]:
    """The code for now; waits for the next one rather than type one about to expire."""
    while True:
        now = time.time()
        live = [c for c in job.codes if c.valid_from <= now < c.valid_from + job.totp_period]
        if live and live[0].valid_from + job.totp_period - now >= 3:
            return live[0].valid_from, live[0].code
        later = [c.valid_from for c in job.codes if c.valid_from > now]
        if not later:
            # A fixed code list with nothing current or ahead (clock skew): offer the newest once.
            newest = max(job.codes, key=lambda c: c.valid_from)
            return newest.valid_from, newest.code
        await asyncio.sleep(min(later) - now + 0.05)


class Flow:
    def __init__(self, page: Page, job: LoginJob) -> None:
        self.page, self.job = page, job
        self.submitted = False  # requests after this are the signed-in application's
        self.code_period: int | None = None
        self._armed = False  # a credential is typed; the next click or Enter sends it

    async def _element(self, selector: str, timeout_ms: int) -> ElementHandle:
        handle = await self.page.wait_for_selector(selector, state="visible", timeout=timeout_ms)
        frame = await handle.owner_frame() if handle else None
        if handle is None or frame is None or not may_type(self.job, frame.url):
            raise Stop("blocked_host")
        return handle

    def _sending(self) -> None:
        self.submitted = self.submitted or self._armed

    async def _value(self, step: Step) -> str:
        if step.action == "fill_username":
            return self.job.username
        if step.action == "fill_password":
            return self.job.password
        if step.action == "fill_totp":
            if not self.job.codes:
                raise Stop("unsupported_second_factor")
            self.code_period, code = await _current_code(self.job)
            return code
        return step.value or ""

    async def _perform(self, step: Step) -> None:
        if step.action == "wait_for":
            await self.page.wait_for_selector(step.selector or "body", timeout=step.timeout_ms)
            return
        if step.action == "press_enter" and not step.selector:
            if not may_type(self.job, self.page.url):
                raise Stop("blocked_host")
            self._sending()
            await self.page.keyboard.press("Enter")
            return
        handle = await self._element(step.selector or "", step.timeout_ms)
        if step.action in ("click", "press_enter"):
            self._sending()
            await (handle.click(timeout=step.timeout_ms) if step.action == "click" else handle.press("Enter"))
            return
        if step.action == "fill" and (await handle.get_attribute("type") or "").lower() == "password":
            raise Stop("bad_step")  # a literal is stored unsealed, so it may not be a password
        await handle.fill(await self._value(step), timeout=step.timeout_ms)
        self._armed = self._armed or step.action in ("fill_password", "fill_totp")

    async def run_steps(self) -> None:
        for index, step in enumerate(self.job.steps):
            try:
                await self._perform(step)
                await settle(self.page, quiet_ms=300, limit_ms=5000)
            except Stop as stop:
                raise Stop(stop.outcome, index, step.action) from None
            except Error:  # Playwright's message can quote what was typed, so it goes no further
                raise Stop("bad_step", index, step.action) from None

    async def _username_field(self) -> str:
        for selector in _USERNAME:
            if await self.page.locator(selector).count():
                return selector
        raise Stop("bad_step")

    async def run_heuristic(self) -> None:
        """Exactly one visible password field on one screen; anything else needs steps."""
        try:
            await self.page.wait_for_selector(_PASSWORD, state="visible", timeout=10_000)
            if await self.page.locator(_PASSWORD).count() != 1:
                raise Stop("bad_step")
            user = await self._username_field()
            await self._perform(Step(action="fill_username", selector=user))
            await self._perform(Step(action="fill_password", selector=_PASSWORD))
            await self._perform(Step(action="press_enter", selector=_PASSWORD))
        except Error:
            raise Stop("bad_step") from None

    async def answer_code(self) -> None:
        """A one-time-code screen the steps did not fill: answer it once."""
        await self._perform(Step(action="fill_totp", selector="input[autocomplete='one-time-code']"))
        await self._perform(Step(action="press_enter", selector="input[autocomplete='one-time-code']"))


async def settle(page: Page, *, quiet_ms: int = 700, limit_ms: int = 10_000) -> None:
    """Wait until the page has made no request for ``quiet_ms``, or ``limit_ms`` passed."""
    last = [time.monotonic()]

    def seen(_request: object) -> None:
        last[0] = time.monotonic()

    events = ("request", "requestfinished", "requestfailed")
    for event in events:
        page.on(event, seen)
    until = time.monotonic() + limit_ms / 1000
    try:
        while time.monotonic() < until and time.monotonic() - last[0] < quiet_ms / 1000:
            await asyncio.sleep(0.05)
    finally:
        for event in events:
            page.remove_listener(event, seen)
