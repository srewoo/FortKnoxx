"""The same login with a wrong password: what the application then does differently."""

from __future__ import annotations

from dataclasses import dataclass
from string import ascii_lowercase, ascii_uppercase, digits

import httpx

from engines.api_testing.auth_material import AuthMaterial, LoginFailed
from engines.api_testing.egress import EgressBlocked
from engines.api_testing.identities import IdentitySession
from engines.api_testing.login_evidence import opens
from engines.api_testing.login_signals import Signature
from engines.api_testing.login_state import LoginRecord
from engines.api_testing.recipe_models import JsonLogin, OAuth2ClientCredentials, OAuth2Password
from engines.api_testing.recipes import login
from engines.api_testing.session_probe import Probe
from engines.api_testing.verify_context import VerifyContext

NO_EVIDENCE = "Nothing showed that this session is signed in"


@dataclass(frozen=True)
class _Answer:
    signature: Signature
    material: AuthMaterial  # whatever session the try left behind


def _mistyped(value: str) -> str:
    """Same length and kinds of character, so a length or complexity rule treats both alike."""

    def shift(char: str) -> str:
        for alphabet in (ascii_lowercase, ascii_uppercase, digits):
            if char in alphabet:
                return alphabet[(alphabet.index(char) + 1) % len(alphabet)]
        return char

    wrong = "".join(map(shift, value))
    if wrong != value:
        return wrong
    return value[:-1] + ("?" if value.endswith("!") else "!")


def _wrong_secret(recipe: object) -> dict[str, str] | None:
    """The one field to get wrong; None when the recipe has no password to mistype."""
    for name in ("password", "client_secret"):
        value = getattr(recipe, name, None)
        if value:
            return {name: _mistyped(value)}
    return None


def _not_allowed(session: IdentitySession, material: AuthMaterial, ctx: VerifyContext) -> str | None:
    """Why no wrong password may be tried for this identity; None when it may."""
    recipe = session.identity.recipe
    add_check = "add a login check to this test user (check_url) so it can be proven"
    mode = getattr(recipe, "verify_login", "auto")
    if mode != "auto" or _wrong_secret(recipe) is None or material.answer is None:
        return add_check
    if ctx.is_production and not recipe.wrong_password_check_on_production:
        return "a wrong password is not tried on production; add a login check (check_url)"
    return None


async def _answer_to(recipe: object, session: IdentitySession) -> _Answer | None:
    """The application's answer to ``recipe``, accepted or not; None when it never got that far."""
    try:
        material = await login(recipe, session.client)
    except LoginFailed as exc:
        return _Answer(exc.answer, AuthMaterial(cookies=exc.cookies)) if exc.answer else None
    return _Answer(material.answer, material) if material.answer else None


async def _configured_again(session: IdentitySession, first: Signature) -> bool:
    """Whether the configured login is still answered as before, so a difference is not just drift."""
    try:
        material = await login(session.identity.recipe, session.client)
    except LoginFailed:
        return False
    if material.answer is None or material.answer.shape != first.shape:
        return False
    session.material = material  # an application with one session per user just dropped the first
    return True


def _token_header(recipe: object) -> str | None:
    """The header an issued token is sent in; None for a login that issues none."""
    if isinstance(recipe, JsonLogin):
        return recipe.token_header
    return "Authorization" if isinstance(recipe, OAuth2Password | OAuth2ClientCredentials) else None


def _accepted_more(recipe: object, material: AuthMaterial, wrong: _Answer) -> bool:
    """A difference counts only when the configured answer is the one that looks like success."""
    mine, other, token = material.answer, wrong.signature, _token_header(recipe)
    if token in material.headers and token not in wrong.material.headers:
        return True  # OAuth2 refuses a wrong password with 400, so the status says nothing here
    return other.status == 401 or mine.status // 100 == 3 or bool(mine.cookies - other.cookies)


async def _decide(session: IdentitySession, material: AuthMaterial, probe: Probe | None) -> LoginRecord:
    record, recipe, mine = session.login_record, session.identity.recipe, material.answer
    wrong = await _answer_to(recipe.model_copy(update=_wrong_secret(recipe)), session)
    if wrong is None or wrong.signature.throttled or mine.throttled:
        return record.decide("unverified", f"{NO_EVIDENCE}; the application limited or broke the login.")
    same = wrong.signature.shape == mine.shape
    # A guest session from the wrong password must not get the page that is offered as proof.
    page = await opens(session, probe, wrong.material) if probe else None
    shut = probe is not None and page is None
    if page is not None and not probe.same_page(page) and wrong.signature == mine:
        return record.decide("unverified", f"{NO_EVIDENCE}; a wrong password is answered the same way, "
                             "though the page it leads to is not identical.")  # fmt: skip
    if not shut and wrong.signature == mine:
        return record.decide("failed", "A wrong password got the same answer as the configured one, "
                             "so the username or password is not being accepted.")  # fmt: skip
    if not shut and same:
        return record.decide("unverified", f"{NO_EVIDENCE}; a wrong password is answered differently "
                             "only in wording, which can change by itself.")  # fmt: skip
    if not same and not _accepted_more(recipe, material, wrong):
        return record.decide("unverified", f"{NO_EVIDENCE}; the wrong-password try was answered differently, "
                             "but nothing marks the configured answer as the successful one.")  # fmt: skip
    if not same and not await _configured_again(session, mine):
        return record.decide("unverified", f"{NO_EVIDENCE}; the login is not answered the same way twice.")
    return record.decide("verified", "A wrong password gets no signed-in page." if shut
                         else "A wrong password is answered differently.")  # fmt: skip


async def control(
    session: IdentitySession, material: AuthMaterial, ctx: VerifyContext, probe: Probe | None
) -> LoginRecord:
    """One wrong-password try per identity per scan, where it is allowed."""
    record = session.login_record
    why = _not_allowed(session, material, ctx)
    if why:
        return record.decide("unverified", f"{NO_EVIDENCE}; {why}.")
    if record.control_sent:
        return record.decide("unverified", f"{NO_EVIDENCE}.")
    record.control_sent = True
    try:
        return await _decide(session, material, probe)
    except (EgressBlocked, httpx.HTTPError):
        return record.decide("unverified", f"{NO_EVIDENCE}; the wrong-password try got no answer.")
