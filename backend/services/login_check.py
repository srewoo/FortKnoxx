"""Whether a test user's login was shown to work, by asking for something that needs one.

WHY: the probes send a signed-in request to a harvested route only after the
anonymous one succeeded, so an expired login was almost never exercised and the
scan ended as complete. This finds addresses that refuse an anonymous caller and
asks for them as each test user. It runs before and after the testing, because a
login can expire on the way.

Only a 2xx answer on such an address shows that a login works. Anything else is
not proof, and without proof no earlier finding may be dropped.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from services.dast_discovery import _build_auth_headers
from services.target_answers import turned_back

logger = logging.getLogger(__name__)

_ASKED, _PROTECTED, _SILENT = 30, 8, 3


class LoginCheck:
    def __init__(
        self,
        client: httpx.AsyncClient,
        target_url: str,
        auth_config: dict[str, Any] | None,
        secondary_auth_config: dict[str, Any] | None,
    ) -> None:
        self.client, self.base = client, target_url.rstrip("/")
        # The configurations, not their headers: a later login replaces the token or cookie in them.
        self._configs = {
            name: config
            for name, config in (("test user", auth_config), ("second test user", secondary_auth_config))
            if config
        }
        self._verified: set[str] = set()  # saved users, by the scan's one login verification
        self._unverified: dict[str, str] = {}
        self._protected: list[str] = []
        self._accepted: set[str] = set()  # who was accepted in the latest round
        self.refusal = ""

    @property
    def given(self) -> dict[str, dict[str, str]]:
        return {name: _build_auth_headers(config) for name, config in self._configs.items()}

    def settle(self, verified: set[str], problems: dict[str, str]) -> None:
        """Take the verdict on saved test users from the login verification: one source for both."""
        names = {"primary": "test user", "secondary": "second test user"}
        self._verified = {names[part] for part in verified}
        self._unverified = {names[part]: why for part, why in problems.items()}
        if self._unverified and not self.refusal:
            self.refusal = next(iter(self._unverified.values()))

    @property
    def shown(self) -> bool:
        """No test user was given, or each one was accepted in the latest round."""
        return self._accepted >= set(self.given)

    async def run(self, candidates: list[str]) -> None:
        self._accepted = set(self._verified)
        signing = {
            name: headers
            for name, headers in self.given.items()
            if headers and name not in self._verified and name not in self._unverified
        }
        if not signing:
            return
        self._protected = self._protected or await self._find_protected(candidates)
        for name, headers in signing.items():
            await self._ask_as(name, headers)

    async def _get(self, url: str, headers: dict[str, str] | None = None) -> httpx.Response | None:
        try:
            return await self.client.get(url, headers=headers, follow_redirects=False)
        except Exception as exc:  # noqa: BLE001 - no answer says nothing about the login
            logger.warning("login check request was not answered: %s", type(exc).__name__)
            return None

    async def _find_protected(self, candidates: list[str]) -> list[str]:
        """Collection addresses first: one object may be closed to this user."""
        found: list[str] = []
        silent = 0
        for path in sorted(candidates, key=lambda p: p.endswith("/1"))[:_ASKED]:
            url = self.base + "/" + path.lstrip("/")
            response = await self._get(url)
            silent = silent + 1 if response is None else 0
            if response is not None and (response.status_code in (401, 403) or turned_back(response)):
                found.append(url)
            if len(found) >= _PROTECTED or silent >= _SILENT:
                break
        return found

    async def _ask_as(self, name: str, headers: dict[str, str]) -> None:
        refused: list[str] = []
        for url in self._protected:
            response = await self._get(url, headers)
            if response is None:
                continue
            if response.is_success:
                self._accepted.add(name)
                return
            if response.status_code in (401, 403) or turned_back(response):
                refused.append(str(response.status_code))
        if refused and not self.refusal:
            self.refusal = self._say(name, refused)

    def _say(self, name: str, refused: list[str]) -> str:
        opened = f"the {name}'s login opened none of {len(self._protected)} addresses that need one"
        if set(refused) == {"403"}:
            return f"{opened}, last status 403; this user may not use them, or the login is not valid"
        return f"{opened}, last status {refused[-1]}; check that the login is still valid"
