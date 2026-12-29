"""Run one browser login in the runner's container and turn it into auth material.

What comes back is only what the browser held. Whether it is a signed-in
session is decided afterwards by ``verify_login``, with the guarded client.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import time
from urllib.parse import urlsplit

import httpx

from engines.api_testing.auth_material import AuthMaterial, jwt_expiry
from engines.api_testing.browser.container import JobStopped, run_job, write_job
from engines.api_testing.browser.contract import BrowserLoginFailed, LoginJob, LoginResult
from engines.api_testing.browser.job import check_values, pins_for, read_result
from engines.api_testing.egress import EgressBlocked, EgressPolicy
from engines.api_testing.http import policy_of
from engines.api_testing.recipe_models import BrowserLogin
from engines.api_testing.totp import codes_ahead
from engines.feature_tiers import experimental_enabled
from services.scanner_broker import BrokerError, ScannerBrokerClient, broker_from_env

logger = logging.getLogger(__name__)
TIMEOUT_ENV = "FORTKNOXX_BROWSER_LOGIN_TIMEOUT_S"
used_periods: dict[tuple[str, str], int] = {}  # per process: an application may refuse a code twice

WHY = {
    "credentials_rejected": "the application did not accept the username or password",
    "totp_rejected": "the one-time code was refused; check the secret and the server's clock",
    "bad_step": "a login step did not work; define or correct the steps",
    "blocked_host": "the login needed a host that is not allowed",
    "unsupported_captcha": "the login page shows a CAPTCHA, which is never solved or bypassed",
    "unsupported_webauthn": "the login asks for a passkey or security key, which is not supported",
    "unsupported_second_factor": "the login asks for a second factor other than a time-based code",
    "timeout": "the login did not finish in time",
    "cancelled": "the scan was stopped",
    "browser_busy": "another browser job is running; try again",
    "browser_unavailable": "no browser is available on this installation",
    "sandbox_unavailable": "the browser's sandbox could not start on this host; see the runbook",
    "not_verified": "the login left nothing to sign requests with",
    "crashed": "the browser failed",
}


def _failed(outcome: str, result: LoginResult | None = None) -> BrowserLoginFailed:
    where = ""
    if result and result.step_index is not None:
        where = f" (step {result.step_index + 1}, {result.action})"
    return BrowserLoginFailed(outcome, f"Browser login: {WHY.get(outcome, outcome)}{where}", result)


def _timeout_s() -> int:
    raw = os.environ.get(TIMEOUT_ENV, "")
    return max(5, min(int(raw), 300)) if raw.isdigit() else 90


def login_job(recipe: BrowserLogin, policy: EgressPolicy) -> LoginJob:
    deadline = _timeout_s()
    codes = []
    if recipe.totp_secret:
        codes = codes_ahead(recipe.totp_secret, time.time(), deadline // recipe.totp_period + 2,
                            after=used_periods.get((recipe.login_url, recipe.username), -1),
                            algorithm=recipe.totp_algorithm, digits=recipe.totp_digits, period=recipe.totp_period)  # fmt: skip
    check = urlsplit(recipe.check_url)
    return LoginJob(
        pins=pins_for(recipe, policy), login_url=recipe.login_url, check_origin=f"{check.scheme}://{check.netloc}",
        username=recipe.username, password=recipe.password, codes=codes, totp_period=recipe.totp_period,
        steps=recipe.steps, token_from=recipe.token_from, capture_headers=recipe.capture_headers,
        user_agent_suffix=f"FortKnoxx-Scan/{policy.scan_id}"[:128], deadline_s=deadline)  # fmt: skip


async def _run(broker: ScannerBrokerClient, job: LoginJob, policy: EgressPolicy) -> LoginResult:
    job_dir = broker.new_job_dir("browser")
    try:
        write_job(job_dir, job.model_dump_json())
        try:
            timed_out = await run_job(broker, "browser", job_dir, policy, job.deadline_s + 30)
        except JobStopped as exc:
            raise _failed("cancelled") from exc
        except BrokerError as exc:
            logger.warning("browser job not run: %s", exc)
            raise _failed("browser_busy" if "HTTP 503" in str(exc) else "browser_unavailable") from exc
        if timed_out:
            raise _failed("timeout")
        return read_result(job_dir)
    finally:
        shutil.rmtree(job_dir, ignore_errors=True)  # the password does not outlive the job


async def _visitor_cookies(recipe: BrowserLogin, client: httpx.AsyncClient) -> dict[str, str]:
    """What the login page hands to anyone, so that a check a guest passes proves nothing."""
    try:
        response = await client.get(recipe.login_url)
    except httpx.HTTPError as exc:
        logger.info("the login page gave a visitor no answer: %s", type(exc).__name__)
        return {}
    return dict(response.cookies)


def _ready(client: httpx.AsyncClient) -> tuple[ScannerBrokerClient, EgressPolicy]:
    if not experimental_enabled("browser_login"):
        raise BrowserLoginFailed(
            "browser_unavailable", "Browser login is off: set FORTKNOXX_EXPERIMENTAL=browser_login."
        )
    policy = policy_of(client)
    if policy is None:  # without a policy there is nothing to say which hosts are allowed
        raise BrowserLoginFailed("browser_unavailable", "Browser login needs the guarded client.")
    try:
        broker = broker_from_env()
    except BrokerError as exc:
        logger.warning("scanner broker is not configured: %s", exc)
        broker = None
    if broker is None:
        raise _failed("browser_unavailable")
    return broker, policy


async def browser_login(recipe: BrowserLogin, client: httpx.AsyncClient) -> AuthMaterial:
    broker, policy = _ready(client)
    try:
        job = await asyncio.to_thread(login_job, recipe, policy)
    except EgressBlocked as exc:
        raise _failed("blocked_host") from exc
    result = await _run(broker, job, policy)
    if result.code_period is not None:
        used_periods[recipe.login_url, recipe.username] = result.code_period
    if result.outcome != "ok":
        raise _failed(result.outcome, result)
    check_values(result, recipe)
    cookies = {c.name: c.value for c in result.cookies}
    if not result.headers and not cookies:
        raise _failed("not_verified", result)
    bearer = next((v for k, v in result.headers.items() if k.lower() == "authorization"), "")
    return AuthMaterial(headers=dict(result.headers), cookies=cookies, expires_at=jwt_expiry(bearer),
                        anonymous_headers=dict(result.public_headers),
                        anonymous_cookies=await _visitor_cookies(recipe, client))  # fmt: skip
