"""Whether the target gave usable answers while a live scan ran.

WHY: a hung application, or a gateway answering 502 for everything, used to end
as a completed scan with nothing found. The egress guard only notices refused
connections, so this counts every request the scan's client sends and what came
back, and asks the target once before and once after the testing.

A target that answers but refuses everything (a throttle, an expired login, a
wrong base path) was not tested either.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

import httpx

from engines.api_testing.http import policy_of
from engines.api_testing.ledger import current_tags
from services.login_check import LoginCheck
from services.target_answers import Api, Logins, is_api, left_the_api, mostly, sent_to_login

logger = logging.getLogger(__name__)

_GATEWAY_ERRORS = frozenset({502, 503, 504})
LOST = "the target stopped answering during the scan"
_UNUSABLE = "the target did not give usable answers"
_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class TargetHealth:
    def __init__(
        self,
        client: httpx.AsyncClient,
        target_url: str,
        *,
        login_headers: Iterable[str] = (),
        api_paths: Iterable[str] = (),
        login: LoginCheck | None = None,
    ) -> None:
        self.client, self.target_url = client, target_url
        self.login = login or LoginCheck(client, target_url, None, None)
        self.sent = self.answered = self.usable = self.server_errors = self.gateway_errors = 0
        self.throttled = self.succeeded = 0
        self.logins, self.api_logins, self.api = Logins(), Logins(), Api()
        self._api_paths = frozenset(httpx.URL(p).path for p in api_paths)
        self.last_bad = self.last_refusal = ""
        self.refused = False  # set by verdict: the answers show the checks were turned away
        self.written: list[str] = []
        self._front = httpx.URL(target_url).path or "/"
        self._login_headers = {"authorization", "cookie", *(h.lower() for h in login_headers)}
        self.answers_now = True
        self._hooks = client.event_hooks
        client.event_hooks = {
            "request": [*self._hooks["request"], self._on_request],
            "response": [*self._hooks["response"], self._on_response],
        }

    async def _on_request(self, request: httpx.Request) -> None:
        self.sent += 1
        self.api.sent += self._asks_api(request)
        policy = policy_of(self.client)
        if request.method in _WRITES and not (policy and policy.stopped):
            self.written.append(request.url.path)

    async def _on_response(self, response: httpx.Response) -> None:
        self.answered += 1
        status = response.status_code
        to_login = sent_to_login(response) or (
            self._asks_api(response.request) and left_the_api(response, self._api_paths)
        )
        if status >= 400 or to_login:
            self.last_refusal = f"last status {status}"
        else:
            self.succeeded += 1
        if status in _GATEWAY_ERRORS or status == 429:
            self.gateway_errors += status != 429
            self.throttled += status == 429
            self.last_bad = f"last status {status}"
        elif status >= 500:
            self.server_errors += 1
            self.last_bad = f"last status {status}"
        else:
            self.usable += 1
        self._note_refusals(response.request, status, to_login)

    def _asks_api(self, request: httpx.Request) -> bool:
        """The token checks are meant to be refused, so they say nothing about the login or the API."""
        return current_tags()["attack_class"] != "auth_bypass" and is_api(request.url.path, self._api_paths)

    def _note_refusals(self, request: httpx.Request, status: int, to_login: bool) -> None:
        api = self._asks_api(request)
        if api:
            self.api.note(status)
        if not self._login_headers & {name.lower() for name in request.headers}:
            return
        # The front page is often public, so it says nothing about the login.
        if request.url.path == self._front or current_tags()["attack_class"] == "auth_bypass":
            return
        self.logins.note(status, to_login)
        if api:
            self.api_logins.note(status, to_login)

    async def check(self) -> bool:
        """One cheap request: does the target answer at all, and not through a gateway error?"""
        try:
            response = await self.client.get(self.target_url)
            self.answers_now = response.status_code not in _GATEWAY_ERRORS
        except httpx.HTTPError as exc:
            logger.warning("health request to the target failed: %s", type(exc).__name__)
            self.answers_now, self.last_bad = False, "the last one got no answer"
        except Exception as exc:  # noqa: BLE001 - a refused request (kill switch, egress rule) is no answer
            logger.warning("health request to the target was not sent: %s", exc)
            self.answers_now = False
        return self.answers_now

    def verdict(self, *, target_lost: bool = False) -> tuple[str | None, str]:
        """``("failed" | "partial" | None, one sentence)``."""
        policy = policy_of(self.client)
        total = self.sent - (policy.stats.get("blocked", 0) if policy else 0)
        if total <= 0:
            return None, ""
        unanswered = max(0, total - self.answered)
        # A 500 to an injection payload is an answer; when half of all requests end so, they are not.
        errors = self.server_errors if not self.usable or self.server_errors * 2 >= total else 0
        bad = unanswered + self.gateway_errors + self.throttled + errors
        counts = f"{bad} of {total} requests failed, {self.last_bad or 'the last one got no answer'}"
        turned_away = self._why_turned_away(total)
        self.refused = bool(turned_away)  # then no probe that "ran" tested anything behind it
        if not self.usable:
            return "failed", f"{_UNUSABLE}: {counts}"
        if target_lost:
            return "partial", f"{LOST}: {counts}"
        if bad * 2 >= total or not self.answers_now:
            return "partial", f"{_UNUSABLE}: {counts}"
        return ("partial", turned_away) if turned_away else (None, "")

    def _why_turned_away(self, total: int) -> str:
        if not self.succeeded:
            return f"{_UNUSABLE}: every one of {total} requests was refused or not found, {self.last_refusal}"
        if self.login.refusal:
            return self.login.refusal
        refused = self._refused_requests()
        if refused:
            return refused
        policy = policy_of(self.client)
        broken = self.api.broken(count_silence=not (policy and policy.stats.get("blocked", 0)))
        return f"{_UNUSABLE} on its API: {broken}" if broken else ""

    def _refused_requests(self) -> str:
        for seen, kind in ((self.logins, "signed-in"), (self.api_logins, "signed-in API")):
            if not mostly(seen.refused, seen.asked):
                continue
            counted = f"on {seen.refused} of {seen.asked} {kind} requests, {seen.last}"
            if seen.forbidden < seen.refused:
                return f"the target refused the test user's login {counted}; check that it is still valid"
            # All 403 with a login shown to work: these addresses are protected, which is no gap.
            if not (self.login.given and self.login.shown):
                return f"the target refused the test user {counted}; this user may not use these addresses"
        return ""

    def close(self) -> None:
        self.client.event_hooks = self._hooks
