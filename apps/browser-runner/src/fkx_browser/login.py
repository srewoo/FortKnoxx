"""One login in a real browser, reported as what happened. The backend decides whether it counts."""

from __future__ import annotations

import asyncio

from playwright.async_api import BrowserContext, Error, Page

from . import blockers, capture, report
from .browser import BrowserUnavailable, launched, new_context
from .contract import LoginJob, LoginResult
from .proxy import PinningProxy
from .steps import Flow, Stop, may_type, settle

_PASSWORD = "input[type=password]"


async def run_login(job: LoginJob) -> LoginResult:
    pins = {(pin.host, pin.port): pin.ip for pin in job.pins}
    async with PinningProxy(pins) as proxy:
        try:
            result = await asyncio.wait_for(_in_browser(job, proxy), timeout=job.deadline_s)
        except TimeoutError:
            result = LoginResult(outcome="timeout")
        except BrowserUnavailable as exc:
            result = LoginResult(outcome=exc.outcome)
        except Error:
            result = LoginResult(outcome="crashed")
        result.blocked_hosts = dict(proxy.blocked.most_common(50))
    return result


async def _resources_only_load(context: BrowserContext, job: LoginJob) -> None:
    """A resource host supplies scripts and styles; nothing may be sent to it."""
    hosts = {(pin.host.lower(), pin.port) for pin in job.pins if pin.kind == "resource"}

    async def gate(route, request) -> None:  # noqa: ANN001 - Playwright's handler signature
        _scheme, host, port = capture.origin(request.url)
        loads = request.method == "GET" and request.resource_type in ("script", "stylesheet", "font", "image")
        await (route.continue_() if (host, port) not in hosts or loads else route.abort())

    if hosts:
        await context.route("**/*", gate)


async def _in_browser(job: LoginJob, proxy: PinningProxy) -> LoginResult:
    async with launched(proxy.url) as browser:
        context = await new_context(browser, job.user_agent_suffix)
        return await sign_in(context, job, proxy)


async def sign_in(context: BrowserContext, job: LoginJob, proxy: PinningProxy) -> LoginResult:
    """The login in this context, which must send through ``proxy``."""
    await _resources_only_load(context, job)
    page = await context.new_page()
    flow = Flow(page, job)
    headers = capture.HeaderCapture(job, flow)
    context.on("request", headers.on_request)
    try:
        outcome, index, action = await _sign_in(page, job, flow, proxy), None, None
    except Stop as stop:
        index, action = stop.step_index, stop.action
        outcome = await _why_stopped(page, job, proxy, stop.outcome)
    url, inputs, message = await report.describe(page, job)
    result = LoginResult(outcome=outcome, step_index=index, action=action, final_url=url, inputs=inputs,
                         page_message=message, code_period=flow.code_period, sandboxed=True)  # fmt: skip
    if outcome == "ok":
        stored = await capture.stored_headers(page, job)
        result.headers = {**stored, **headers.after}
        result.public_headers = dict(headers.before)
        result.cookies = await capture.cookies(context, job)
    return result


async def _sign_in(page: Page, job: LoginJob, flow: Flow, proxy: PinningProxy) -> str:
    try:
        response = await page.goto(job.login_url, wait_until="domcontentloaded", timeout=30_000)
    except Error:
        raise Stop("blocked_host" if proxy.blocked else "bad_step") from None
    if proxy.blocked and response is not None and response.status == 403:
        raise Stop("blocked_host")
    await settle(page, limit_ms=5000)
    if not may_type(job, page.url):
        raise Stop("blocked_host")
    if blocked := await blockers.blocking(page):
        raise Stop(blocked)
    await (flow.run_steps() if job.steps else flow.run_heuristic())
    await settle(page)
    if await blockers.code_field(page) and flow.code_period is None:
        await flow.answer_code()
        await settle(page)
    return await _after(page, job, flow, proxy)


async def _after(page: Page, job: LoginJob, flow: Flow, proxy: PinningProxy) -> str:
    """What the screen after the last step says. ``ok`` only means the flow finished."""
    if blocked := await blockers.blocking(page):
        return blocked
    if page.url.startswith("chrome-error:"):
        return "blocked_host" if proxy.blocked else "crashed"
    if await blockers.code_field(page):
        return "totp_rejected" if flow.code_period is not None else "unsupported_second_factor"
    if await blockers.visible(page, _PASSWORD):
        return "credentials_rejected"
    if await blockers.other_factor(page):
        return "unsupported_second_factor"
    if capture.origin(page.url) not in (capture.origin(job.login_url), capture.origin(job.check_origin)):
        return "blocked_host"  # the flow ended somewhere it may not be, so nothing there is the application's
    return "ok"


async def _why_stopped(page: Page, job: LoginJob, proxy: PinningProxy, outcome: str) -> str:
    """A step usually fails because something else is on the screen; say that instead."""
    if outcome in ("blocked_host", "unsupported_second_factor"):
        return outcome
    if blocked := await blockers.blocking(page):
        return blocked
    if proxy.blocked and (page.url.startswith("chrome-error:") or not may_type(job, page.url)):
        return "blocked_host"
    return outcome
