"""How an application says "not signed in": login redirects, login forms, look-alike answers."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from urllib.parse import unquote, urljoin, urlsplit

import httpx

from engines.api_testing.html_forms import Form, parse_page

LOGIN_PATH = re.compile(r"/(?:log[-_]?in|sign[-_]?in|sso|session/new)(?:\.\w+)?/?$", re.IGNORECASE)
_THROTTLED = re.compile(r"too many|(?<!b)(?<!un)locked|try again later|captcha|rate.?limit", re.IGNORECASE)
_VOLATILE = re.compile(r"[A-Za-z0-9+/_=.-]{16,}|\d+")
_HIDDEN = re.compile(r"<input[^>]+type=[\"']?hidden[^>]*>", re.IGNORECASE)
_SIGN_UP = re.compile(r"regist|sign[-_]?up|join|create|reset|forgot", re.IGNORECASE)
_CSRF_COOKIES = {"XSRF-TOKEN": "X-XSRF-TOKEN", "csrftoken": "X-CSRFToken"}


def redirect_target(resp: httpx.Response, url: str) -> str | None:
    """Where a 3xx points. ``url``: the address asked for, not the pinned IP the request went to."""
    location = resp.headers.get("location")
    return urljoin(url, location) if 300 <= resp.status_code < 400 and location else None


def leaves_site(target: str | None, url: str) -> bool:
    return bool(target) and urlsplit(target).netloc.lower() != urlsplit(url).netloc.lower()


def is_login_address(target: str, login_url: str) -> bool:
    path, own = urlsplit(target).path, urlsplit(login_url).path
    # Where the login page is the front page, going there after signing in is normal.
    return bool(LOGIN_PATH.search(path)) or (own not in ("", "/") and path == own)


def _password_forms(body: str, page_url: str) -> list[Form]:
    """Forms with exactly one password box (a change-password form has more)."""
    forms, _ = parse_page(page_url, body)
    return [f for f in forms if sum(x.kind == "password" for x in f.fields) == 1]


def login_form(body: str, page_url: str, login_url: str, username_field: str = "") -> Form | None:
    """The form that signs a user in, never a sign-up form that happens to come first.

    One posting to a login address wins; else the only password form on the page, unless its
    address says it creates an account.
    """
    forms = _password_forms(body, page_url)
    matching = [f for f in forms if f.action == login_url or is_login_address(f.action, login_url)]
    named = [f for f in matching if any(x.name == username_field for x in f.fields)]
    if matching:
        return (named or matching)[0]
    only = forms[0] if len(forms) == 1 else None
    return only if only and not _SIGN_UP.search(only.path) else None


def shows_login_form(resp: httpx.Response, url: str, login_url: str = "") -> bool:
    """A login form posting to a login address: an "add user" form elsewhere does not count."""
    if "html" not in resp.headers.get("content-type", "").lower():
        return False
    wanted = login_url or url
    return any(is_login_address(f.action, wanted) for f in _password_forms(resp.text, url))


def says_no_session(resp: httpx.Response, url: str, login_url: str = "") -> bool:
    """A refusal that reads as "sign in first": 401, a trip to the login page, or the login form."""
    target = redirect_target(resp, url)
    if resp.status_code == 401 or (target and is_login_address(target, login_url)):
        return True
    return shows_login_form(resp, url, login_url)


def refused(resp: httpx.Response, url: str, login_url: str = "") -> bool:
    """The door is closed. A busy or broken application has not said so."""
    return resp.status_code == 403 or says_no_session(resp, url, login_url)


def undecided(resp: httpx.Response) -> bool:
    """Throttled, locked or broken: it says nothing about who is asking."""
    return resp.status_code in (423, 429) or resp.status_code >= 500


def normalised(text: str) -> str:
    """A body with tokens, ids and times blanked."""
    return _VOLATILE.sub("#", _HIDDEN.sub("", text))


def body_digest(text: str) -> str:
    """So two identical refusals compare equal."""
    return hashlib.sha256(normalised(text).encode()).hexdigest()


@dataclass(frozen=True)
class Signature:
    """What an application answered to a login."""

    status: int
    redirect: str | None
    cookies: frozenset[str]
    body: str
    throttled: bool = False

    @property
    def shape(self) -> tuple[int, str | None, frozenset[str]]:
        """What wording noise cannot change: status class, redirect target, cookies set."""
        return self.status // 100, self.redirect, self.cookies


def signature(resp: httpx.Response) -> Signature:
    location = resp.headers.get("location")
    return Signature(
        resp.status_code,
        _VOLATILE.sub("#", location) if location else None,
        frozenset(resp.cookies.keys()),
        body_digest(resp.text),
        undecided(resp) or bool(_THROTTLED.search(resp.text[:2000])),
    )


def csrf_headers(cookies: dict[str, str]) -> dict[str, str]:
    """Single-page apps expect their CSRF cookie back as a header on every write."""
    return {header: unquote(cookies[name]) for name, header in _CSRF_COOKIES.items() if cookies.get(name)}


def json_of(resp: httpx.Response) -> object:
    try:
        return json.loads(resp.text)
    except ValueError:
        return None
