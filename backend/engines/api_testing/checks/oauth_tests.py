"""OAuth flow tests (FK-OAUTH001..004), task 4.5.

``run_oauth_tests(config, session)`` is the entry point. ``session`` is an
``IdentitySession`` for a user that is already signed in at the
authorization server: the authorize step needs a session cookie, so give the
identity ``static_material`` (cookie) or a cookie/form-login recipe.
Interactive logins (MFA, CAPTCHA, consent screens that need a click) are out
of scope: no browser is used.

All traffic goes through the session's guarded client, redirects are read
from ``Location`` and never followed, and requests are tagged ``auth_bypass``
for the coverage ledger.
"""

from __future__ import annotations

from engines.api_testing.checks.oauth_common import OAuthFlowConfig
from engines.api_testing.checks.oauth_flows import implicit_flow_test, missing_state_test, replayed_state_test
from engines.api_testing.checks.oauth_pkce import pkce_tests
from engines.api_testing.checks.oauth_redirect import redirect_tests
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.ledger import attack_context
from engines.api_testing.proof import ProofResult, ProofTest, run_proof

__all__ = ["OAuthFlowConfig", "build_oauth_tests", "run_oauth_tests"]


def build_oauth_tests(config: OAuthFlowConfig, session: IdentitySession,
                      token_session: IdentitySession | None = None) -> list[ProofTest]:
    """All OAuth proof tests. The token endpoint is called by an anonymous client identity."""
    token = token_session or IdentitySession(Identity(name="oauth-client", role="anonymous"), session.client)
    return [
        *redirect_tests(config, session),
        missing_state_test(config, session),
        replayed_state_test(config, session),
        *pkce_tests(config, session, token),
        implicit_flow_test(config, session),
    ]


async def run_oauth_tests(config: OAuthFlowConfig, session: IdentitySession,
                          token_session: IdentitySession | None = None) -> list[ProofResult]:
    results: list[ProofResult] = []
    with attack_context("auth_bypass"):
        for test in build_oauth_tests(config, session, token_session):
            results.append(await run_proof(test))
    return results
