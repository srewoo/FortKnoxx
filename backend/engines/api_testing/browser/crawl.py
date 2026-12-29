"""Build one crawl job from the scan's users, run it, and read what it saw."""

from __future__ import annotations

import asyncio
import os
import shutil
from typing import Any
from urllib.parse import urlsplit

from engines.api_testing.browser.container import run_job, write_job
from engines.api_testing.browser.contract import Cookie, Pin
from engines.api_testing.browser.events import CrawlDone, CrawlRequest, read_events
from engines.api_testing.browser.job import port_of
from engines.api_testing.browser.login import login_job, used_periods
from engines.api_testing.browser.scan_contract import CrawlIdentity, CrawlJob
from engines.api_testing.egress import EgressPolicy
from engines.api_testing.identities import identity_from_auth_config
from engines.api_testing.recipe_models import BrowserLogin
from engines.api_testing.safe_get import _CHANGES_STATE, HAS_SIDE_EFFECT
from services.scanner_broker import ScannerBrokerClient

SECONDS_ENV = "FORTKNOXX_BROWSER_CRAWL_MAX_SECONDS"


def _seconds() -> int:
    raw = os.environ.get(SECONDS_ENV, "")
    return max(30, min(int(raw), 1800)) if raw.isdigit() else 600


def _identity(name: str, config: dict[str, Any] | None, policy: EgressPolicy) -> CrawlIdentity:
    """A browser user signs in inside the job, so the application's own storage is there."""
    if not config:
        return CrawlIdentity(name=name)
    saved = config.get("identity")
    if saved is not None and isinstance(saved.recipe, BrowserLogin):
        return CrawlIdentity(name=name, login=login_job(saved.recipe, policy))
    material = identity_from_auth_config(name, config).static_material
    if material is None:  # a saved user of another kind: what its login left on the config
        headers = dict(config.get("headers") or {})
        if config.get("bearer_token"):
            headers["Authorization"] = f"Bearer {config['bearer_token']}"
        pairs = (p.partition("=") for p in str(config.get("cookie") or "").split(";") if "=" in p)
        cookies = {key.strip(): value.strip() for key, _, value in pairs}
    else:
        headers, cookies = material.headers, material.cookies
    return CrawlIdentity(name=name, headers=headers,
                         cookies=[Cookie(name=k, value=v) for k, v in cookies.items()])  # fmt: skip


def crawl_job(
    target_url: str,
    users: dict[str, dict[str, Any] | None],
    policy: EgressPolicy,
    *,
    click: bool,
    max_pages: int,
    seeds: list[str],
) -> CrawlJob:
    """Raises ``EgressBlocked``. ``users``: the signed-in parts to crawl, besides the anonymous one."""
    host, port = (urlsplit(target_url).hostname or "").lower(), port_of(target_url)
    identities = [CrawlIdentity(name="anonymous")]
    identities += [_identity(name, config, policy) for name, config in users.items() if config]
    return CrawlJob(
        pins=[Pin(host=host, port=port, ip=policy.resolve_pinned(host, port), kind="target")],
        target_url=target_url, identities=identities, click=click,
        seeds=[s for s in dict.fromkeys(seeds) if s.startswith("/") and not s.startswith("//")][:200],
        changes_state=_CHANGES_STATE.pattern, side_effect_words=HAS_SIDE_EFFECT.pattern,
        max_pages=max(1, min(max_pages, 200)), max_seconds=_seconds(),
        requests_per_s=max(1.0, min(policy.rate_per_s, 200.0)),
        user_agent_suffix=f"FortKnoxx-Scan/{policy.scan_id}"[:128])  # fmt: skip


def _remember_codes(job: CrawlJob, done: CrawlDone) -> None:
    """A later login of the same user must not offer a one-time code the crawl used."""
    logins = {i.name: i.login for i in job.identities if i.login}
    for report in done.identities:
        login = logins.get(report.name)
        if login and report.code_period is not None:
            used_periods[login.login_url, login.username] = report.code_period


async def run_crawl(
    broker: ScannerBrokerClient, job: CrawlJob, policy: EgressPolicy
) -> tuple[list[CrawlRequest], CrawlDone | None, int, bool]:
    """``(requests, summary, lines refused, timed out)``. Raises ``JobStopped`` and ``BrokerError``."""
    job_dir = broker.new_job_dir("crawl")
    try:
        await asyncio.to_thread(write_job, job_dir, job.model_dump_json())
        # Each browser user's login comes on top of the crawl's own time.
        logins = sum(i.login.deadline_s for i in job.identities if i.login)
        timeout = min(job.max_seconds + logins + 30, 1830)
        timed_out = await run_job(broker, "browser-scan", job_dir, policy, timeout)
        requests, done, rejected = read_events(job_dir, {i.name for i in job.identities})
    finally:
        shutil.rmtree(job_dir, ignore_errors=True)  # sessions do not outlive the job
    if done:
        _remember_codes(job, done)
    return requests, done, rejected, timed_out
