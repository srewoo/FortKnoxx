"""Things a login cannot be taken past. Detection is best effort; success is never assumed from it."""

from __future__ import annotations

import re

from playwright.async_api import Error, Page

_CAPTCHA = (
    ".g-recaptcha, .h-captcha, .cf-turnstile, iframe[src*='recaptcha'], iframe[src*='hcaptcha'], "
    "iframe[src*='turnstile'], iframe[title*='captcha' i], img[src*='captcha' i], input[name*='captcha' i]"
)
_CODE_FIELD = "input[autocomplete='one-time-code']"
_OTHER_FACTOR = re.compile(
    r"(sent|send|emailed|texted).{0,40}(code|link).{0,40}(e-?mail|phone|sms|text)"
    r"|check your (e-?mail|phone)|approve (the |this )?(sign[- ]?in|request|notification)|security question",
    re.IGNORECASE,
)


async def visible(page: Page, selector: str) -> bool:
    try:
        matches = page.locator(selector)
        return any([await matches.nth(i).is_visible() for i in range(min(await matches.count(), 5))])
    except Error:  # the page was navigating
        return False


async def captcha(page: Page) -> bool:
    return await visible(page, _CAPTCHA)


async def code_field(page: Page) -> bool:
    return await visible(page, _CODE_FIELD)


async def webauthn_asked(page: Page) -> bool:
    try:
        return bool(await page.evaluate("window.__fkxWebauthn === true"))
    except Error:
        return False


async def other_factor(page: Page) -> bool:
    try:
        return bool(_OTHER_FACTOR.search(await page.inner_text("body", timeout=1000)))
    except Error:
        return False


async def blocking(page: Page) -> str | None:
    """The outcome for something standing in the way, or None."""
    if await webauthn_asked(page):
        return "unsupported_webauthn"
    if await captcha(page):
        return "unsupported_captcha"
    return None
