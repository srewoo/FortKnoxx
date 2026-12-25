"""What one answer of the target says about the login and about its API.

WHY apart from the totals: public pages answering 200 outnumber and hide an API
that refuses the test user or fails every request, and a cookie application
refuses with a redirect to its login page rather than with 401.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import httpx

_LOGIN_PAGE = re.compile(
    r"/(log[-_]?in|sign[-_]?in|sign[-_]?on|sso|session/new|session[-_/]expired|auth|authorize)(\.\w+)?/?$",
    re.I,
)
_API_PATH = re.compile(r"(^|/)(api|rest|graphql)(/|$)|^/v\d+(/|$)", re.I)
_ENOUGH = 4


def sent_to_login(response: httpx.Response) -> bool:
    """A redirect to a login page from somewhere that is not itself part of logging in."""
    location = response.headers.get("location")
    if not (300 <= response.status_code < 400 and location):
        return False
    asked = response.request.url
    try:
        went = asked.join(location).path
    except httpx.InvalidURL:
        return False
    return bool(_LOGIN_PAGE.search(went)) and not _LOGIN_PAGE.search(asked.path)


def turned_back(response: httpx.Response) -> bool:
    """A redirect that did not serve what was asked for: to a login page, to another
    host or to the front page. Only a trailing slash or the scheme may differ."""
    location = response.headers.get("location")
    if not (300 <= response.status_code < 400 and location):
        return False
    asked = response.request.url
    try:
        went = asked.join(location)
    except httpx.InvalidURL:
        return False
    return went.host != asked.host or went.path.rstrip("/") != asked.path.rstrip("/")


def left_the_api(response: httpx.Response, declared: frozenset[str]) -> bool:
    """An API request redirected out of the API (another host, the front page, a sign-in page)."""
    if not turned_back(response):
        return False
    asked = response.request.url
    went = asked.join(response.headers["location"])
    return went.host != asked.host or not is_api(went.path, declared)


def is_api(path: str, declared: frozenset[str]) -> bool:
    return path in declared or bool(_API_PATH.search(path))


def mostly(part: int, whole: int) -> bool:
    """Nine in ten, over enough requests to mean something."""
    return part >= _ENOUGH and part * 10 >= whole * 9


@dataclass
class Logins:
    """How signed-in requests were answered."""

    asked: int = 0
    refused: int = 0
    forbidden: int = 0  # of those refused, the ones answered 403: a permission, not always the login
    last: str = ""

    def note(self, status: int, to_login: bool) -> None:
        if to_login or status in (401, 403):
            self.refused += 1
            self.asked += 1
            self.forbidden += status == 403
            self.last = f"last status {status}" + (" redirected away" if to_login else "")
        elif status < 400:
            self.asked += 1


@dataclass
class Api:
    """How requests to the API were answered. A 404 says nothing about whether the API works."""

    sent: int = 0
    heard: int = 0
    answered: int = 0
    failed: int = 0
    last: str = ""

    def note(self, status: int) -> None:
        self.heard += 1
        if status == 404:
            return
        self.answered += 1
        if status >= 500 or status == 429:
            self.failed += 1
            self.last = f"last status {status}"

    def broken(self, *, count_silence: bool) -> str:
        """``count_silence``: requests without an answer failed too (none were held back by the scan)."""
        silent = max(0, self.sent - self.heard) if count_silence else 0
        bad, total = self.failed + silent, self.answered + silent
        if not mostly(bad, total):
            return ""
        return f"{bad} of {total} API requests failed, {self.last or 'the last one got no answer'}"
