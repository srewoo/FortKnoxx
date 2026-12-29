"""What a signed-in browser holds that a plain HTTP client needs."""

from __future__ import annotations

import json
from typing import Any

from playwright.async_api import BrowserContext, Error, Page, Request

from .contract import AUTH_HEADERS, Cookie, LoginJob
from .steps import Flow, origin


class HeaderCapture:
    """Login headers the page itself sends to the application, before and after signing in."""

    def __init__(self, job: LoginJob, flow: Flow) -> None:
        self.flow = flow
        self.origins = {origin(job.login_url), origin(job.check_origin)}
        self.wanted = (AUTH_HEADERS - {"cookie"}) | {name.lower() for name in job.capture_headers}
        self.after: dict[str, str] = {}
        self.before: dict[str, str] = {}

    def on_request(self, request: Request) -> None:
        if origin(request.url) not in self.origins:
            return  # never what an identity provider or another host was sent
        kept = self.after if self.flow.submitted else self.before
        # ``headers`` holds what the page's own code set, which is what a login adds.
        kept.update({k: v for k, v in request.headers.items() if k.lower() in self.wanted})


def _dig(raw: str, path: str | None) -> str | None:
    if not path:
        return raw
    try:
        value: Any = json.loads(raw)
    except ValueError:
        return None
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value if isinstance(value, str) else None


async def stored_headers(page: Page, job: LoginJob) -> dict[str, str]:
    """Tokens the page keeps in storage: only the keys named, only on the application's origin."""
    if origin(page.url) not in (origin(job.login_url), origin(job.check_origin)):
        return {}
    out: dict[str, str] = {}
    for source in job.token_from:
        try:
            raw = await page.evaluate("([s, k]) => window[s + 'Storage'].getItem(k)", [source.storage, source.key])
        except Error:
            continue
        value = _dig(raw, source.json_path) if isinstance(raw, str) else None
        if value:
            out[source.header.lower()] = f"{source.prefix}{value}"
    return out


async def cookies(context: BrowserContext, job: LoginJob) -> list[Cookie]:
    """The target's cookies, HttpOnly ones included; the longest path wins a shared name."""
    hosts = {origin(job.login_url)[1], origin(job.check_origin)[1]}
    found: dict[str, Cookie] = {}
    for item in await context.cookies():
        domain = str(item.get("domain", "")).lstrip(".").lower()
        if not domain or not any(host == domain or host.endswith(f".{domain}") for host in hosts):
            continue
        cookie = Cookie(name=item["name"], value=item["value"], path=item.get("path", "/"))
        if cookie.name not in found or len(cookie.path) > len(found[cookie.name].path):
            found[cookie.name] = cookie
    return list(found.values())[:50]
