"""FK-OAUTH002 (state handling) and FK-OAUTH004 (implicit flow), task 4.5.

``state`` is mostly a client-side defence. Only what the authorization
server shows is tested (missing or replayed ``state`` still yields a code),
and the findings say so; they are low severity.
"""

from __future__ import annotations

from engines.api_testing.checks.oauth_common import (
    OAuthFlowConfig,
    authorize,
    callback_params,
    got_code,
    location_of,
    nonce,
)
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict

_CLIENT_SIDE_NOTE = (" This is mostly a client-side concern: only the authorization server's behaviour was "
                     "tested, so confirm that the client app also checks `state` on the callback.")


def _code_without_state(resp, cfg: OAuthFlowConfig) -> Verdict:
    """Passes when a code was issued and the redirect carries no ``state``."""
    code = got_code(resp, cfg.authorization_endpoint, cfg.redirect_uri)
    params = callback_params(location_of(resp, cfg.authorization_endpoint))
    hit = bool(code) and "state" not in params
    return Verdict(hit, "signature", "code issued without state" if hit else "no code, or state present")


def missing_state_test(cfg: OAuthFlowConfig, session: IdentitySession) -> ProofTest:
    async def baseline() -> Run:
        resp, step = await authorize("baseline", session, cfg)
        return Run([step], ok=bool(got_code(resp, cfg.authorization_endpoint, cfg.redirect_uri)))

    async def control() -> Run:  # with a state the redirect must echo it, so the oracle fails
        resp, step = await authorize("control", session, cfg, state=nonce("st"))
        return Run([step], verdict=_code_without_state(resp, cfg))

    async def attack() -> Run:
        resp, step = await authorize("attack", session, cfg, state=None)
        return Run([step], verdict=_code_without_state(resp, cfg))

    return ProofTest(
        test_id="FK-OAUTH002", title="OAuth authorization request accepted without state", cwe="CWE-352",
        severity="low", target=cfg.authorization_endpoint, baseline=baseline, control=control, attack=attack,
        description="The authorization server issued a code for a request that carried no `state`."
                    + _CLIENT_SIDE_NOTE)


def replayed_state_test(cfg: OAuthFlowConfig, session: IdentitySession) -> ProofTest:
    reused = nonce("st")

    async def _with_state(label: str) -> tuple[Run, bool]:
        resp, step = await authorize(label, session, cfg, state=reused)
        ok = bool(got_code(resp, cfg.authorization_endpoint, cfg.redirect_uri))
        echoed = callback_params(location_of(resp, cfg.authorization_endpoint)).get("state") == reused
        return Run([step], ok=ok, verdict=Verdict(ok and echoed, "signature", "code issued for reused state")), ok

    async def baseline() -> Run:
        return (await _with_state("baseline"))[0]

    async def control() -> Run:  # an unknown client must not get a code, whatever the state
        resp, step = await authorize("control", session, cfg, state=reused, client_id=nonce("fkx-unknown"))
        hit = bool(got_code(resp, cfg.authorization_endpoint, cfg.redirect_uri))
        return Run([step], verdict=Verdict(hit, "signature", "code issued to unknown client"))

    async def attack() -> Run:
        return (await _with_state("attack"))[0]

    return ProofTest(
        test_id="FK-OAUTH002", title="OAuth authorization server accepts a replayed state", cwe="CWE-352",
        severity="low", target=cfg.authorization_endpoint, baseline=baseline, control=control, attack=attack,
        description="The same `state` value was accepted twice and a code issued each time."
                    + _CLIENT_SIDE_NOTE)


def implicit_flow_test(cfg: OAuthFlowConfig, session: IdentitySession) -> ProofTest:
    def token_in_location(resp) -> Verdict:
        params = callback_params(location_of(resp, cfg.authorization_endpoint))
        hit = "access_token" in params
        return Verdict(hit, "marker", "access_token in Location" if hit else "no access_token in Location")

    async def baseline() -> Run:
        resp, step = await authorize("baseline", session, cfg)
        return Run([step], ok=bool(got_code(resp, cfg.authorization_endpoint, cfg.redirect_uri)))

    async def control() -> Run:  # the code flow must not put an access token in the redirect
        resp, step = await authorize("control", session, cfg)
        return Run([step], verdict=token_in_location(resp))

    async def attack() -> Run:
        resp, step = await authorize("attack", session, cfg, response_type="token")
        return Run([step], verdict=token_in_location(resp))

    return ProofTest(
        test_id="FK-OAUTH004", title="OAuth implicit flow enabled", cwe="CWE-522", severity="medium",
        target=cfg.authorization_endpoint, baseline=baseline, control=control, attack=attack,
        description="`response_type=token` returns an access token in the redirect fragment, where browser "
                    "history, referrers and scripts can expose it. Use the code flow with PKCE instead.")
