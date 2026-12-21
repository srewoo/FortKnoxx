"""FK-OAUTH003: PKCE downgrade (task 4.5).

Baseline: a code issued with an S256 challenge redeems with the right
verifier, so the server accepts PKCE. Attacks: redeem such a code with no
``code_verifier``; or request ``code_challenge_method=plain`` and redeem it.
Control: redeeming a never-issued code, which no server may honour; it
stays valid even on a server that ignores PKCE altogether.
"""

from __future__ import annotations

import base64
import hashlib
import secrets

from engines.api_testing.checks.oauth_common import (
    OAuthFlowConfig,
    authorize,
    got_code,
    nonce,
    redeem,
    token_issued,
)
from engines.api_testing.evidence import Step
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run


def s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


async def _issue(label: str, session: IdentitySession, cfg: OAuthFlowConfig, challenge: str,
                 method: str) -> tuple[str | None, Step]:
    resp, step = await authorize(label, session, cfg, code_challenge=challenge, code_challenge_method=method)
    return got_code(resp, cfg.authorization_endpoint, cfg.redirect_uri), step


def pkce_test(cfg: OAuthFlowConfig, authz: IdentitySession, token: IdentitySession, variant: str) -> ProofTest:
    """``variant``: ``no_verifier`` or ``plain_method``."""
    verifier = secrets.token_urlsafe(48)

    async def baseline() -> Run:
        code, step = await _issue("baseline", authz, cfg, s256(verifier), "S256")
        if code is None:
            return Run([step], ok=False)
        resp, redeemed = await redeem("baseline", token, cfg, code, verifier)
        return Run([step, redeemed], ok=token_issued(resp).passed)

    async def control() -> Run:
        resp, step = await redeem("control", token, cfg, nonce("fkx-unissued"), verifier)
        return Run([step], verdict=token_issued(resp))

    async def attack() -> Run:
        if variant == "plain_method":
            code, step = await _issue("attack", authz, cfg, verifier, "plain")
            sent: str | None = verifier
        else:
            code, step = await _issue("attack", authz, cfg, s256(verifier), "S256")
            sent = None
        if code is None:
            return Run([step], verdict=token_issued(None))
        resp, redeemed = await redeem("attack", token, cfg, code, sent)
        return Run([step, redeemed], verdict=token_issued(resp))

    detail = ("redeemed a code issued with a PKCE challenge without any code_verifier"
              if variant == "no_verifier" else
              "accepted code_challenge_method=plain although it also supports S256")
    return ProofTest(
        test_id="FK-OAUTH003", title=f"OAuth PKCE downgrade ({variant})", cwe="CWE-757",
        severity="high" if variant == "no_verifier" else "medium", target=cfg.token_endpoint,
        baseline=baseline, control=control, attack=attack,
        description=f"The authorization server {detail}, so PKCE does not protect against code interception.")


def pkce_tests(cfg: OAuthFlowConfig, authz: IdentitySession, token: IdentitySession) -> list[ProofTest]:
    return [pkce_test(cfg, authz, token, v) for v in ("no_verifier", "plain_method")]
