"""What the crawler does on a page: read its links and press the controls that look harmless."""

from __future__ import annotations

import re

from playwright.async_api import ElementHandle, Error, Page

from .steps import settle

_LINKS = """() => [...document.querySelectorAll('a[href]')].map(a => a.href).concat(
  [...document.querySelectorAll('form')].filter(f => f.method === 'get').map(f => f.action)).slice(0, 500)"""
_CONTROLS = "button, [role=button], [role=tab], [role=menuitem], summary, [aria-haspopup]"
_LABEL = """e => [e.innerText, e.getAttribute('aria-label'), e.getAttribute('name'), e.id, e.title, e.value]
  .filter(Boolean).join(' ').slice(0, 300)"""
# Never a control that submits a form, or one inside a form that would write.
_INERT = """e => !e.disabled && !(e.form && e.type === 'submit') && !e.closest('form[method=post i]')
  && !e.closest('a[href]')"""
_PER_PAGE = 30


async def links(page: Page) -> list[str]:
    try:
        return [str(url) for url in await page.evaluate(_LINKS)]
    except Error:
        return []


async def _harmless(control: ElementHandle, words: re.Pattern[str]) -> bool:
    try:
        return bool(
            await control.is_visible() and await control.evaluate(_INERT)
            and not words.search(await control.evaluate(_LABEL))
        )  # fmt: skip
    except Error:
        return False


async def press_controls(page: Page, words: re.Pattern[str], budget: int) -> int:
    """Click what looks harmless, at most ``budget`` times; returns how many were clicked."""
    here, clicked = page.url, 0
    try:
        controls = (await page.query_selector_all(_CONTROLS))[:_PER_PAGE]
    except Error:
        return 0
    for control in controls:
        if clicked >= budget or page.url != here:
            break  # a click that moved on: the new address is in the frontier by now
        if not await _harmless(control, words):
            continue
        try:
            await control.click(timeout=1000, no_wait_after=True)
        except Error:
            continue
        clicked += 1
        await settle(page, quiet_ms=300, limit_ms=3000)
    return clicked
