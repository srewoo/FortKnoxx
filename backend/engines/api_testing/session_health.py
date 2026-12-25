"""Notice that a session ended, sign in again a few times, and otherwise stop using it.

A refusal alone proves nothing: a user is refused other people's objects all the
time. So a doubtful answer is settled by asking again for something only this
session was able to get. With nothing to ask for, the answer stays unknown.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from typing import TYPE_CHECKING

import httpx

from engines.api_testing.auth_material import LoginFailed
from engines.api_testing.egress import EgressBlocked
from engines.api_testing.ledger import attack_context
from engines.api_testing.login_signals import refused, says_no_session, undecided
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.session_probe import Probe

if TYPE_CHECKING:
    from engines.api_testing.identities import Exchange, IdentitySession

logger = logging.getLogger(__name__)
MAX_REFRESHES = 3
MAX_PROBE_SEARCH = 5


def login_url_of(session: IdentitySession) -> str:
    recipe = session.identity.recipe
    return str(getattr(recipe, "login_url", "") or "")


def looks_signed_out(session: IdentitySession, resp: httpx.Response, url: str) -> bool:
    return says_no_session(resp, url, login_url_of(session))


def _doubtful(session: IdentitySession, resp: httpx.Response, method: str, url: str) -> bool:
    if looks_signed_out(session, resp, url) or resp.status_code == 403:
        return True
    if session.probe:
        return session.probe.looks_like_a_visitor(resp)
    # Nothing to ask for afterwards, so whatever a logout could look like counts.
    return method == "GET" and (resp.status_code == 404 or 300 <= resp.status_code < 400)


async def learn(session: IdentitySession, url: str, mine: httpx.Response) -> None:
    """Adopt a page this session got as the probe, but only one that a visitor is refused."""
    if url in session.tried or len(session.tried) >= MAX_PROBE_SEARCH:
        return
    session.tried.add(url)
    try:
        with attack_context("discovery", identity="anonymous"):
            visitor = await session.client.get(url)
    except httpx.HTTPError as exc:
        logger.info("visitor check of %s got no answer: %s", url, type(exc).__name__)
        return
    if refused(visitor, url, login_url_of(session)):
        session.probe = replace(Probe.seen(session.identity, url, mine, visitor), learned=True)


async def alive(session: IdentitySession, *, just_signed_in: bool = False) -> bool | None:
    """Ask for what worked before. None: nothing to ask for, or no answer that says anything."""
    probe = session.probe
    if probe is None:
        return None
    try:
        with attack_context("discovery"):
            resp = await session.fetch(probe.url, probe.query)
    except httpx.HTTPError as exc:
        logger.info("session check of %s got no answer: %s", session.identity.name, type(exc).__name__)
        return None
    if undecided(resp):
        return None
    if probe.learned and resp.status_code in (404, 410):
        session.probe = None  # deleted, perhaps by the scan itself: that is not a logout
        return None
    shown = probe.still_shows(resp, login_url_of(session))
    if not shown and just_signed_in and probe.learned and not looks_signed_out(session, resp, probe.url):
        session.probe = None  # a deleted object may answer 403, 400 or an empty 200 instead of 404
        return None
    return shown


def give_up(session: IdentitySession, why: str) -> None:
    record = session.login_record
    record.lost = True
    record.decide("failed", f"The session ended during the scan and {why}.")
    logger.warning("%s: %s", session.identity.name, record.reason)


async def restore(session: IdentitySession) -> bool | None:
    """A fresh login that demonstrably works; otherwise the identity is out. None: could not tell."""
    while session.can_refresh and session.refreshes < MAX_REFRESHES:
        session.refreshes += 1
        try:
            session.material = await session.log_in_again()
        except (LoginFailed, EgressBlocked) as exc:  # the same refused password again could lock the account
            logger.info("%s was refused when logging in again: %s", session.identity.name, exc)
            break
        except httpx.HTTPError as exc:
            logger.info("%s could not log in again: %s", session.identity.name, type(exc).__name__)
            continue
        probed = session.probe
        if await alive(session, just_signed_in=True):
            return True
        if probed and session.probe is None:
            return None  # what was asked for is what stopped answering, not the login
    give_up(session, "logging in again did not restore it" if session.can_refresh
            else "a fixed token or cookie cannot be renewed")  # fmt: skip
    return False


async def lost_and_restored(
    session: IdentitySession, resp: httpx.Response, method: str, url: str
) -> bool | None:
    """None: the session is fine. True: it had ended and is back. False: it is gone.

    Raises ``SessionUnavailable`` when a doubtful answer cannot be settled either way.
    """
    if not _doubtful(session, resp, method, url):
        return None
    state = await alive(session)
    if state:
        return None
    restored = None if state is None else await restore(session)
    if restored is None:
        raise SessionUnavailable(f"could not tell whether {session.display_name} was still signed in")
    return restored


async def _ended(session: IdentitySession, resp: httpx.Response, exchange: Exchange) -> bool:
    """A signed-out answer, or a doubtful one that asking again shows to be a logout."""
    if looks_signed_out(session, resp, exchange.url):
        return True
    return _doubtful(session, resp, exchange.method, exchange.url) and await alive(session) is False


async def resend_for_cleanup(
    session: IdentitySession, exchange: Exchange, resp: httpx.Response
) -> httpx.Response:
    """Removing test data gets one fresh login, whatever the scan made of this session before.

    No skipping and no giving up: the caller reports what could not be removed.
    """
    record = session.login_record
    if not session.can_refresh or record.cleanup_login_failed:
        return resp
    if not await _ended(session, resp, exchange):
        return resp
    try:
        session.material = await session.log_in_again()
        return await session.resend(exchange)
    except LoginFailed as exc:  # only a refused login stops the attempts for the other objects
        logger.warning("%s was refused when signing in to clean up: %s", session.identity.name, exc)
        record.cleanup_login_failed = True
    except (EgressBlocked, httpx.HTTPError) as exc:
        logger.warning("%s could not sign in to clean up: %s", session.identity.name, type(exc).__name__)
    return resp
