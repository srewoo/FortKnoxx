"""What the login page looked like, for a person to fix the recipe. No screenshots, no secrets."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from playwright.async_api import Error, Page

from .contract import Input, LoginJob

_INPUTS = """() => [...document.querySelectorAll('input')].filter(i => i.type !== 'hidden' && i.offsetParent !== null)
  .slice(0, 20).map(i => ({type: i.type.slice(0, 32), name: (i.name || '').slice(0, 128),
                           autocomplete: (i.getAttribute('autocomplete') || '').slice(0, 64)}))"""
_MESSAGE = "[role=alert], .error, .alert, .error-message, [aria-live=assertive]"


def bare_url(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))[:2048]


def scrub(text: str, job: LoginJob) -> str:
    for secret in (job.password, job.username, *(c.code for c in job.codes)):
        if secret:
            text = text.replace(secret, "[removed]")
    return " ".join(text.split())[:300]


async def describe(page: Page, job: LoginJob) -> tuple[str, list[Input], str]:
    """``(final_url, inputs, page_message)``."""
    try:
        inputs = [Input(**item) for item in await page.evaluate(_INPUTS)]
    except Error:
        inputs = []
    message = ""
    try:
        for text in await page.locator(_MESSAGE).all_inner_texts():
            if text.strip():
                message = scrub(text, job)
                break
    except Error:
        message = ""
    return bare_url(page.url), inputs, message
