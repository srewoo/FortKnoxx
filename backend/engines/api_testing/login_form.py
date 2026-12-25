"""HTML form login: open the page, send what its form would send, and read the answer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from engines.api_testing.auth_material import AuthMaterial, LoginFailed
from engines.api_testing.html_forms import Form
from engines.api_testing.login_signals import (
    is_login_address,
    leaves_site,
    login_form,
    redirect_target,
    shows_login_form,
    signature,
)
from engines.api_testing.recipe_models import FormLogin

_MAX_HOPS = 3
SSO = ("the login sends users to another site (single sign-on), which needs a browser login; "
       "that is not supported yet")  # fmt: skip
_SCRIPTED = (
    "the login page builds its form with JavaScript, which needs a browser login; that is not supported yet"
)


@dataclass
class _Page:
    url: str
    html: str = ""
    form: Form | None = None
    cookies: dict[str, str] = field(default_factory=dict)
    elsewhere: str = ""  # the other host the login page redirected to

    @property
    def scripted(self) -> bool:
        return self.form is None and "<script" in self.html.lower()


def _cookie_header(jar: dict[str, str]) -> dict[str, str] | None:
    return {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())} if jar else None


async def _open(r: FormLogin, client: httpx.AsyncClient) -> _Page:
    """The login page. An address that only accepts the POST gives an empty page."""
    page = _Page(r.login_url)
    for _ in range(_MAX_HOPS):
        resp = await client.get(page.url, headers=_cookie_header(page.cookies))
        page.cookies.update(resp.cookies)
        target = redirect_target(resp, page.url)
        if leaves_site(target, page.url):
            # Often only apex to www: the configured address decides, and the reason names the host.
            page.elsewhere = urlsplit(target).netloc
            break
        if target is None:
            if resp.status_code == 200:
                page.html = resp.text
                page.form = login_form(resp.text, page.url, r.login_url, r.username_field)
            break
        page.url = target
    return page


def _data(r: FormLogin, page: _Page) -> dict[str, str]:
    hidden = {f.name: f.value for f in page.form.fields if f.kind == "hidden"} if page.form else {}
    data = {**hidden, r.username_field: r.username, r.password_field: r.password}
    if r.csrf_field and r.csrf_field not in data:
        name = re.escape(r.csrf_field)
        match = re.search(rf'name=["\']{name}["\'][^>]*value=["\']([^"\']*)', page.html) or re.search(
            rf'value=["\']([^"\']*)["\'][^>]*name=["\']{name}["\']', page.html
        )
        if not match:
            raise LoginFailed(f"form_login: CSRF field '{r.csrf_field}' not found")
        data[r.csrf_field] = match.group(1)
    return data


def _refusal(r: FormLogin, page: _Page, resp: httpx.Response, url: str, jar: dict[str, str]) -> str | None:
    """Why the answer to the form is not a signed-in session; None when nothing says so."""
    target = redirect_target(resp, url)
    if leaves_site(target, url):
        return SSO
    if resp.status_code >= 400:
        return f"HTTP {resp.status_code}, {len(jar)} cookies"
    if target and (is_login_address(target, r.login_url) or re.search(r"[?&]error\b", target)):
        return (
            "the application sent the login back to the login page, so the username or password was refused"
        )
    if resp.status_code == 200 and shows_login_form(resp, url, r.login_url):
        return "the application showed the login form again, so the username or password was refused"
    if page.scripted and resp.status_code == 200 and resp.text == page.html:
        return _SCRIPTED
    return None if jar else f"HTTP {resp.status_code}, 0 cookies"


async def _submit(
    r: FormLogin, page: _Page, client: httpx.AsyncClient
) -> tuple[httpx.Response, str, dict[str, str]]:
    data, jar = _data(r, page), dict(page.cookies)
    first = page.form.action if page.form else r.login_url
    steps = [(first, data if r.totp_url else {**data, **r.code()})]
    if r.totp_secret and r.totp_url:
        steps.append((r.totp_url, r.code()))
    for url, form in steps:
        resp = await client.post(url, data=form, headers=_cookie_header(jar))
        jar.update(resp.cookies)
        if resp.status_code >= 400:
            break
    return resp, url, jar


async def form_login(r: FormLogin, client: httpx.AsyncClient) -> AuthMaterial:
    page = await _open(r, client)
    resp, url, jar = await _submit(r, page, client)
    reason = _refusal(r, page, resp, url, jar)
    if reason:
        if page.scripted and reason != SSO:
            reason = f"{_SCRIPTED} (the application answered HTTP {resp.status_code})"
        if page.elsewhere:
            reason = f"the login page redirects to another host ({page.elsewhere}); {reason}"
        raise LoginFailed(f"form_login: {reason}", signature(resp), jar)
    return AuthMaterial(cookies=jar, landing=redirect_target(resp, url), answer=signature(resp),
                        anonymous_cookies=page.cookies)  # fmt: skip
