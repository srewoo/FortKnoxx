"""Collect the pages with forms that each test user can open (read-only)."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from engines.api_testing.context import ContextEngine, param_values
from engines.api_testing.html_forms import Form, parse_page
from engines.api_testing.identities import Exchange, IdentitySession
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.object_ids import safe_segment
from engines.api_testing.safe_get import is_safe_to_open

MAX_PAGES = 60
MAX_PER_ROUTE = 3


@dataclass(frozen=True)
class Page:
    template: str
    url: str
    forms: tuple[Form, ...]


async def open_page(session: IdentitySession, template: str, url: str) -> tuple[Page | None, list[str]]:
    """The page and its links; None when it isn't an HTML page this user may open."""
    try:
        resp = await session.send(Exchange("GET", url))
    except (httpx.HTTPError, SessionUnavailable):
        return None, []
    if resp.status_code != 200 or "html" not in resp.headers.get("content-type", "").lower():
        return None, []
    forms, links = parse_page(url, resp.text)
    return Page(template, url, tuple(forms)), links


async def collect_pages(
    engine: ContextEngine, name: str, session: IdentitySession, base_url: str, routes: list[tuple[str, str]]
) -> list[Page]:
    """Pages without a parameter, then the record pages they link to or that take the user's own id."""
    base = base_url.rstrip("/") + "/"
    gets = sorted({t for m, t in routes if m in ("GET", "ANY") and is_safe_to_open(t)})
    flat, keyed = [t for t in gets if "{" not in t], [t for t in gets if "{" in t]
    pages: list[Page] = []
    linked: dict[str, None] = {}
    for template in engine.capped("pages to look for forms on", flat, MAX_PAGES):
        page, links = await open_page(session, template, urljoin(base, template.lstrip("/")))
        linked.update(dict.fromkeys(links))
        if page:
            pages.append(page)
    if not pages and not keyed:
        return []
    own = sorted(v for v in engine.self_values.get(name, ()) if safe_segment(v))[:1]
    for template in keyed[: MAX_PAGES - len(flat[:MAX_PAGES])]:
        urls = [
            u
            for u in linked
            if urlsplit(u)[:2] == urlsplit(base)[:2]
            and urlsplit(u).path not in flat
            and param_values(template, urlsplit(u).path)
            and is_safe_to_open(u)
        ]
        if own and template.count("{") == 1:
            filled = template[: template.index("{")] + own[0] + template[template.index("}") + 1 :]
            urls.append(urljoin(base, filled.lstrip("/")))
        for url in list(dict.fromkeys(urls))[:MAX_PER_ROUTE]:
            page, _ = await open_page(session, template, url)
            if page:
                pages.append(page)
    return pages


def route_of(form: Form, routes: list[tuple[str, str]]) -> str:
    """The known route a form posts to, or its address with the ids blanked."""
    method = form.effective_method
    known = [t for m, t in routes if m in (method, "ANY") and (t == form.path or param_values(t, form.path))]
    return (
        min(known, key=lambda t: (t.count("{"), t))
        if known
        else form.shape[1].split("?")[0].replace("{}", "{id}")
    )
