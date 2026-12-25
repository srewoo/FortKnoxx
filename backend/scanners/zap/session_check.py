"""Did the target accept the login ZAP was given?

Proof is one address that refuses an anonymous request and answers 2xx with
the user's headers. It is asked after ZAP has finished, so a login that
expired during the run does not count. Only GET, only the target's origin.
"""

from __future__ import annotations

import asyncio
import logging
import re
from urllib.parse import urljoin, urlparse

import httpx

from engines.api_testing.egress import EgressBlocked, EgressPolicy
from engines.api_testing.http import build_client
from engines.api_testing.safe_get import is_safe_to_open

from .automation import SESSION_KILLERS
from .config import ZapScanConfig
from .scope import encoded_url, origin_pattern

logger = logging.getLogger(__name__)

_COMMON_PATHS = ("/api/me", "/me", "/api/users/me", "/api/profile", "/profile", "/api/account", "/account")
_MAX_PROBES = 25
_BUDGET_S = 60.0
_LOGIN_PAGE = re.compile(r"log[-_]?in|sign[-_]?in|/auth", re.IGNORECASE)


def probe_client(target_url: str) -> httpx.AsyncClient:
    # ZAP already sends this login to this host; private targets are ones the scan was allowed to reach.
    host = (urlparse(target_url).hostname or "").lower()
    policy = EgressPolicy(
        scan_id="zap-login-check", allowed_hosts={host}, allow_private=True, rate_per_s=5, burst=5
    )
    return build_client(policy, timeout_s=5.0)


def probe_addresses(config: ZapScanConfig) -> list[str]:
    seeds = list(config.seed_urls)
    seeds += [r["url"] for r in config.seed_requests if str(r.get("method", "")).upper() == "GET"]
    seeds += [urljoin(config.target_url, path) for path in _COMMON_PATHS] + [config.target_url]
    origin = re.compile(origin_pattern(config.target_url))
    excluded = [re.compile(p) for p in [*config.spider.scope_excludes, *SESSION_KILLERS]]

    def may_open(url: str) -> bool:
        path = url.split("://", 1)[-1].partition("/")[2]
        return (
            bool(origin.match(url))
            and is_safe_to_open(f"/{path}")
            and not any(p.match(url) for p in excluded)
        )

    return [u for u in dict.fromkeys(map(encoded_url, seeds)) if may_open(u)][:_MAX_PROBES]


def _refused(response: httpx.Response) -> bool:
    if response.status_code == 401:
        return True
    return response.is_redirect and bool(_LOGIN_PAGE.search(response.headers.get("location", "")))


async def check_session(config: ZapScanConfig, headers: dict[str, str]) -> str:
    """``authenticated``, ``unauthenticated`` (the login was refused) or ``unverified``."""
    try:
        return await asyncio.wait_for(_ask(config, headers), timeout=_BUDGET_S)
    except TimeoutError:
        logger.warning("login check ran out of time: the target answers too slowly")
        return "unverified"


async def _ask(config: ZapScanConfig, headers: dict[str, str]) -> str:
    rejected = False
    async with probe_client(config.target_url) as client:
        for url in probe_addresses(config):
            try:
                anonymous = await client.get(url)
                signed_in = await client.get(url, headers=headers)
            except (httpx.HTTPError, httpx.InvalidURL, EgressBlocked, UnicodeError) as exc:
                logger.info("login check could not open one address: %s", type(exc).__name__)
                continue
            if signed_in.is_success and (_refused(anonymous) or anonymous.status_code == 403):
                return "authenticated"
            rejected = rejected or _refused(signed_in)
    return "unauthenticated" if rejected else "unverified"
