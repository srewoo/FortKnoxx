"""Decide whether a test user is really signed in (only positive evidence counts).

In this order: the check the user configured; a request that a visitor is
refused and this session is not; and, only if that decides nothing, the same
login with a wrong password, which must be answered differently. A session
cookie can be a guest's, so such a page must also name the user or be shut to
whatever the wrong password leaves behind.
"""

from __future__ import annotations

import logging
from dataclasses import replace

import httpx

from engines.api_testing.auth_material import AuthMaterial, LoginFailed
from engines.api_testing.egress import EgressBlocked
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.ledger import attack_context
from engines.api_testing.login_control import control
from engines.api_testing.login_evidence import check, contrast, passive
from engines.api_testing.login_graphql import graphql_probe
from engines.api_testing.login_state import LoginRecord
from engines.api_testing.recipe_models import FormLogin, JsonLogin
from engines.api_testing.verify_context import VerifyContext

__all__ = ["VerifyContext", "failed_check", "verify"]
logger = logging.getLogger(__name__)


def _cookie_session(recipe: object, material: AuthMaterial) -> bool:
    """A password login that yields only cookies, which a refused login may hand out too."""
    if isinstance(recipe, JsonLogin) and recipe.token_header in material.headers:
        return False
    return isinstance(recipe, FormLogin | JsonLogin) and bool(material.cookies)


async def _evidence(session: IdentitySession, material: AuthMaterial, ctx: VerifyContext) -> LoginRecord:
    record, recipe = session.login_record, session.identity.recipe
    if getattr(recipe, "verify_login", "auto") == "off":
        return record.decide("unverified", "Login verification is turned off for this test user.")
    if getattr(recipe, "check_url", None):
        return await check(session, material)
    unsure = _cookie_session(recipe, material)
    probe = await passive(session, material, ctx, want_name=unsure)
    probe = probe or await graphql_probe(session, material, ctx)
    if probe and (not unsure or (probe.marker and probe.account)):
        record.decide("verified", "Signing in opens a page that visitors are refused.")
    else:
        await control(session, material, ctx, probe)
    if record.state == "verified":
        session.had_success = True
        session.probe = probe or await contrast(session, material, ctx)
    return record


async def failed_check(identity: Identity, material: AuthMaterial, client: httpx.AsyncClient) -> str | None:
    """Why the configured check fails right after login; None if it passes or there is none.

    Decided on a copy, so the scan still verifies the identity itself.
    """
    recipe = identity.recipe
    if not getattr(recipe, "check_url", None) or recipe.verify_login == "off":
        return None
    session = IdentitySession(replace(identity, login=LoginRecord()), client)
    session.material = material
    record = await check(session, material)
    return record.reason if record.state == "failed" else None


async def verify(session: IdentitySession, ctx: VerifyContext) -> LoginRecord:
    """Set the identity's login state, once per scan."""
    record = session.login_record
    # An earlier suite had no way to ask a GraphQL application who is calling; this one has.
    retry = record.state == "unverified" and bool(ctx.graphql_urls)
    if session.is_anonymous or (record.state is not None and not retry):
        return record
    with attack_context("discovery"):
        try:
            material = await session.ensure()
            return await _evidence(session, material, ctx)
        except (LoginFailed, EgressBlocked) as exc:
            return record.decide("failed", f"The login failed: {exc}.")
        except httpx.HTTPError as exc:
            logger.warning("login of %s: %s", session.identity.name, type(exc).__name__)
            return record.decide("failed", f"The login got no usable answer ({type(exc).__name__}).")
