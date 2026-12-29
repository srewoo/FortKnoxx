"""One hardened Chromium: sandbox on, every request through the given proxy."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from playwright.async_api import Browser, BrowserContext, Error, async_playwright

# QUIC and non-proxied UDP would leave without passing the proxy.
_ARGS = ["--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
_INIT = """
delete window.RTCPeerConnection; delete window.webkitRTCPeerConnection;
window.__fkxWebauthn = false;
const refuse = () => { window.__fkxWebauthn = true; return Promise.reject(new DOMException('unsupported', 'NotAllowedError')); };
Object.defineProperty(navigator, 'credentials', {configurable: true, value: {get: refuse, create: refuse,
  store: () => Promise.resolve(), preventSilentAccess: () => Promise.resolve()}});
"""


class BrowserUnavailable(RuntimeError):
    def __init__(self, outcome: str) -> None:
        super().__init__(outcome)
        self.outcome = outcome


@asynccontextmanager
async def launched(proxy_url: str) -> AsyncIterator[Browser]:
    """A sandboxed headless Chromium. There is no way to ask for one without the sandbox."""
    async with async_playwright() as playwright:
        try:
            browser = await playwright.chromium.launch(
                headless=True, chromium_sandbox=True, args=_ARGS, proxy={"server": proxy_url}
            )
        except Error as exc:
            text = str(exc).lower()
            sandbox = "sandbox" in text or "namespace" in text
            raise BrowserUnavailable("sandbox_unavailable" if sandbox else "browser_unavailable") from None
        try:
            yield browser
        finally:
            await browser.close()


async def new_context(
    browser: Browser, user_agent_suffix: str = "", **extra: object
) -> BrowserContext:
    """A fresh profile: nothing stored, no downloads, no service workers, no extra permissions."""
    options: dict[str, object] = {"accept_downloads": False, "service_workers": "block", **extra}
    if user_agent_suffix:
        probe = await browser.new_page()
        agent = await probe.evaluate("navigator.userAgent")
        await probe.close()
        options["user_agent"] = f"{agent} {user_agent_suffix}"
    context = await browser.new_context(**options)
    await context.add_init_script(_INIT)
    context.on("dialog", lambda dialog: dialog.dismiss())
    return context
