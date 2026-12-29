"""Requests that tell a signed-in session apart from a visitor (never a write)."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

import httpx

from engines.api_testing.auth_material import AuthMaterial
from engines.api_testing.context import SELF_PATHS
from engines.api_testing.identities import IdentitySession
from engines.api_testing.ledger import attack_context
from engines.api_testing.login_identity import names_someone
from engines.api_testing.login_signals import leaves_site, refused, shows_login_form, undecided
from engines.api_testing.login_state import LoginRecord
from engines.api_testing.proof import is_real_success
from engines.api_testing.safe_get import is_safe_to_open
from engines.api_testing.session_health import login_url_of
from engines.api_testing.session_probe import Probe
from engines.api_testing.verify_context import VerifyContext

# Where applications commonly answer "who am I".
_WELL_KNOWN = ("/api/me", "/me", "/api/users/me", "/api/user", "/rest/user/whoami", "/api/whoami",
               "/api/profile", "/profile", "/account", "/dashboard")  # fmt: skip
_MAX_CANDIDATES = 30
_MAX_SWEEP = 100  # further routes asked for as a visitor when the likely ones decide nothing


def _succeeded(session: IdentitySession, resp: httpx.Response, url: str) -> bool:
    return is_real_success(resp) and not shows_login_form(resp, url, login_url_of(session))


def _is_whoami(url: str) -> bool:
    return bool(SELF_PATHS.search(urlsplit(url).path)) or url.endswith("whoami")


def _tells_apart(
    session: IdentitySession, url: str, visitors: list[httpx.Response], mine: httpx.Response
) -> bool:
    """Every kind of visitor is refused, and this session is not."""
    shut = all(refused(v, url, login_url_of(session)) for v in visitors)
    if not _succeeded(session, mine, url):
        # "Not found" behind a door that visitors cannot open still means the door opened.
        return mine.status_code in (404, 405, 422) and shut
    if shut:
        return True
    answered = all(v.status_code < 400 or v.status_code in (401, 403) for v in visitors)
    return answered and _is_whoami(url) and names_someone(mine) and not any(map(names_someone, visitors))


def _addresses(
    session: IdentitySession, material: AuthMaterial, ctx: VerifyContext
) -> tuple[list[str], list[str]]:
    """Addresses worth asking for, most telling first, and the remaining routes."""
    base = ctx.base_url.rstrip("/") + "/"
    gets = sorted({t for m, t in ctx.routes if m in ("GET", "ANY")})
    own = session.identity.user_id or "1"
    flat = [t for t in gets if "{" not in t]
    filled = [re.sub(r"\{[^}]+\}", own, t) for t in gets if "{" in t]
    ordered = [*(t for t in flat if SELF_PATHS.search(t)), *flat[:20], *filled[:6], *_WELL_KNOWN]
    root = urlsplit(base).path.rstrip("/")

    def allowed(urls: list[str]) -> list[str]:
        inside = [u for u in urls if ctx.in_scope(urlsplit(u).path.removeprefix(root) or "/")]
        return [u for u in dict.fromkeys(inside) if is_safe_to_open(u)]

    likely = [urljoin(base, t.lstrip("/")) for t in ordered]
    if material.landing and not leaves_site(material.landing, base):
        likely.insert(0, material.landing)
    likely = allowed(likely)[:_MAX_CANDIDATES]
    others = allowed([urljoin(base, t.lstrip("/")) for t in [*flat, *filled]])
    return likely, [u for u in others if u not in likely][:_MAX_SWEEP]


def candidates(session: IdentitySession, material: AuthMaterial, ctx: VerifyContext) -> list[str]:
    return _addresses(session, material, ctx)[0]


async def visit(
    session: IdentitySession, url: str, material: AuthMaterial, query: str | None = None
) -> list[httpx.Response]:
    """As a visitor: bare, and holding whatever the application hands out or takes before signing in."""
    held = dict(material.anonymous_headers)
    if material.anonymous_cookies:
        held["Cookie"] = "; ".join(f"{k}={v}" for k, v in material.anonymous_cookies.items())
    out = []
    for headers in [None, held] if held else [None]:
        with attack_context(identity="anonymous"):
            out.append(
                await session.client.request(
                    "POST" if query else "GET", url, headers=headers, json={"query": query} if query else None
                )
            )
    return out


async def _probe_at(session: IdentitySession, url: str, material: AuthMaterial) -> Probe | None:
    """The visitor is asked before and after, so a one-off refusal proves nothing."""
    visitors = await visit(session, url, material)
    if any(map(undecided, visitors)):
        return None
    if all(_succeeded(session, v, url) for v in visitors) and not _is_whoami(url):
        return None  # open to everyone: it cannot tell anyone apart
    mine = await session.fetch(url)
    if undecided(mine) or not _tells_apart(session, url, visitors, mine):
        return None
    again = await visit(session, url, material)
    if any(map(undecided, again)) or not _tells_apart(session, url, again, mine):
        return None
    return Probe.seen(session.identity, url, mine, visitors[0])


def _named(probe: Probe) -> bool:
    return bool(probe.marker) and probe.account


async def _refused_probe(session: IdentitySession, url: str, material: AuthMaterial) -> Probe | None:
    """One visitor request per route, and the session is only used on a door that is shut to them."""
    visitors = await visit(session, url, material)
    if not all(refused(v, url, login_url_of(session)) for v in visitors):
        return None
    return await _probe_at(session, url, material)


async def passive(
    session: IdentitySession, material: AuthMaterial, ctx: VerifyContext, *, want_name: bool
) -> Probe | None:
    """The first page that tells this session apart; with ``want_name``, preferably one naming the user."""
    unnamed: Probe | None = None
    likely, others = _addresses(session, material, ctx)
    for ask, urls in ((_probe_at, likely), (_refused_probe, others)):
        for url in urls:
            try:
                probe = await ask(session, url, material)
            except httpx.HTTPError:
                continue
            if probe and (_named(probe) or not want_name):
                return probe
            unnamed = unnamed or probe
        if unnamed:
            break
    return unnamed


async def opens(session: IdentitySession, probe: Probe, material: AuthMaterial) -> httpx.Response | None:
    """The probe page as another session (from a wrong password) gets it; None when it is shut."""
    headers = dict(material.headers)
    if material.cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in material.cookies.items())
    with attack_context(identity="anonymous"):
        resp = await session.client.request(
            "POST" if probe.query else "GET", probe.url, headers=headers,
            json={"query": probe.query} if probe.query else None)  # fmt: skip
    got = resp.status_code == probe.status and not refused(resp, probe.url, login_url_of(session))
    return resp if got else None


async def contrast(session: IdentitySession, material: AuthMaterial, ctx: VerifyContext) -> Probe | None:
    """For a login proven another way: a page that looks different to visitors, to watch for a logout."""
    for url in candidates(session, material, ctx):
        try:
            visitors = await visit(session, url, material)
            mine = await session.fetch(url)
        except httpx.HTTPError:
            continue
        if any(map(undecided, visitors)) or not _succeeded(session, mine, url):
            continue
        probe = Probe.seen(session.identity, url, mine, visitors[0])
        if not any(probe.still_shows(v, login_url_of(session)) for v in visitors):
            return probe
    return None


async def check(session: IdentitySession, material: AuthMaterial) -> LoginRecord:
    """The configured check decides, provided a visitor cannot pass it too."""
    record, recipe = session.login_record, session.identity.recipe
    url, wanted = recipe.check_url, recipe.check_contains

    def passes(resp: httpx.Response) -> bool:
        return _succeeded(session, resp, url) and (not wanted or wanted in resp.text)

    mine = await session.fetch(url)
    if not passes(mine):
        return record.decide("failed", "The configured login check did not pass after signing in.")
    visitors = [*await visit(session, url, material), *await visit(session, url, material)]
    if any(passes(v) for v in visitors):
        return record.decide("unverified", "The configured login check also passes without signing in, "
                             "so it proves nothing.")  # fmt: skip
    if any(map(undecided, visitors)):
        return record.decide("unverified", "The application limited or broke the visitor's try of the "
                             "configured login check, so it proves nothing.")  # fmt: skip
    session.probe = Probe.seen(session.identity, url, mine, visitors[0], wanted)
    session.had_success = True
    return record.decide("verified", "The configured login check passed.")
