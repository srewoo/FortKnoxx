"""FK-OAUTH001: redirect_uri validation (task 4.5).

One ``ProofTest`` per variant. Baseline: the registered URI gets the normal
redirect with a code. Control: the same registered request, judged against
the attacker URI, must not pass; a garbage URI is also sent and recorded.
Attack: the variant URI. Oracle: the server redirects the code to that URI.
"""

from __future__ import annotations

from urllib.parse import urlparse, urlunparse

from engines.api_testing.checks.oauth_common import (
    OAuthFlowConfig,
    authorize,
    callback_params,
    issued_to,
    location_of,
    nonce,
    target_of,
)
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict

GARBAGE_URI = "fkx-not-a-uri"


def redirect_variants(registered: str, rand: str) -> dict[str, str]:
    """Attacker-controlled candidates; hosts are ``.invalid`` or a sibling of the registered host."""
    parsed = urlparse(registered)
    labels = (parsed.hostname or "").split(".")
    parent = ".".join(labels[1:]) if len(labels) > 2 else parsed.hostname
    port = f":{parsed.port}" if parsed.port else ""
    path = parsed.path or "/"
    other_scheme = "http" if parsed.scheme == "https" else "https"
    return {
        "external_host": urlunparse(parsed._replace(netloc=f"fkx-{rand}.invalid{port}")),
        "parent_domain_subdomain": urlunparse(parsed._replace(netloc=f"fkx-{rand}.{parent}{port}")),
        "path_traversal": f"{registered}/../fkx-{rand}",
        "prefix_suffix_char": registered + "x",
        "prefix_suffix_host": registered + ".evil.invalid",
        "different_scheme": urlunparse(parsed._replace(scheme=other_scheme)),
        "userinfo_trick": urlunparse(parsed._replace(netloc=f"{parsed.netloc}@fkx-{rand}.invalid", path=path)),
    }


def _registered_ok(resp, cfg: OAuthFlowConfig) -> bool:
    loc = location_of(resp, cfg.authorization_endpoint)
    return bool(loc and target_of(loc) == cfg.redirect_uri and "code" in callback_params(loc))


def redirect_test(cfg: OAuthFlowConfig, session: IdentitySession, variant: str, attack_uri: str) -> ProofTest:
    base = cfg.authorization_endpoint

    async def baseline() -> Run:
        resp, step = await authorize("baseline", session, cfg)
        return Run([step], ok=_registered_ok(resp, cfg))

    async def control() -> Run:
        resp, step = await authorize("control", session, cfg)
        verdict = issued_to(resp, base, attack_uri)  # registered request must not satisfy the oracle
        garbage_resp, garbage = await authorize("control_garbage", session, cfg, redirect_uri=GARBAGE_URI)
        accepts_garbage = issued_to(garbage_resp, base, GARBAGE_URI).passed
        verdict.detail += "; garbage URI " + ("ACCEPTED" if accepts_garbage else "rejected")
        return Run([step, garbage], verdict=verdict)

    async def attack() -> Run:
        resp, step = await authorize("attack", session, cfg, redirect_uri=attack_uri)
        verdict = issued_to(resp, base, attack_uri)
        return Run([step], verdict=Verdict(verdict.passed, verdict.kind, f"{variant}: {verdict.detail}"))

    return ProofTest(
        test_id="FK-OAUTH001", title=f"OAuth redirect_uri validation bypass ({variant})", cwe="CWE-601",
        severity="high", target=cfg.authorization_endpoint, baseline=baseline, control=control, attack=attack,
        description=("The authorization server redirected an authorization code or token to a redirect_uri "
                     f"that is not the registered one (variant: {variant}). An attacker who lures a user to "
                     "such a link receives the code and can take over the account."),
    )


def redirect_tests(cfg: OAuthFlowConfig, session: IdentitySession) -> list[ProofTest]:
    rand = nonce("").lstrip("-")
    return [redirect_test(cfg, session, name, uri) for name, uri in redirect_variants(cfg.redirect_uri, rand).items()]
