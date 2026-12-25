"""Re-confirm probe findings through the proof protocol (task 2.2 retrofit).

``multi_role_probe`` and ``write_access_probe`` find candidates; each
finding carries ``replay`` metadata. This module rebuilds the matching
``ProofTest`` and runs it:

* ``confirmed`` → the finding keeps its severity, gains ``proof_outcome``
  and an ``evidence_bundle``.
* anything else → the finding moves to ``needs_review``, drops to ``info`` and
  loses ``runtime_verified``; the probe's own guess is not enough.

Findings without ``replay`` are leads the probe already marked for review.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from engines.api_testing.access_report import one_per_flaw
from engines.api_testing.identities import Identity, IdentitySession, identity_from_auth_config
from engines.api_testing.login_state import SessionUnavailable
from engines.api_testing.proof import ProofTest, run_proof
from engines.api_testing.proofs_declared import declared_anon_proof
from engines.api_testing.proofs_owner import forged_owner_proof
from engines.api_testing.proofs_read import cross_user_read_proof, unauthenticated_read_proof
from engines.api_testing.proofs_write import cross_user_delete_proof, cross_user_update_proof
from engines.specialized.multi_role_probe import identity_of

logger = logging.getLogger(__name__)


def _build(replay: dict[str, Any], s: dict[str, IdentitySession], ids: dict[str, str | None]) -> ProofTest | None:
    kind, template = replay.get("kind"), replay.get("template")
    if kind == "bola_read":
        attacker = replay.get("attacker", "secondary")
        owner = "primary" if attacker == "secondary" else "secondary"
        return cross_user_read_proof(replay["url"], owner=s[owner], attacker=s[attacker], anon=s["anonymous"],
                                     owner_id=str(replay["owner_id"]), attacker_id=ids[attacker], template=template)
    if kind == "unauth_read":
        owner = "primary" if ids["primary"] == str(replay.get("owner_id")) else "secondary"
        return unauthenticated_read_proof(replay["url"], owner=s[owner], anon=s["anonymous"],
                                          base_url=replay.get("base_url") or replay["url"],
                                          owner_id=str(replay["owner_id"]), template=template)
    if kind == "declared_anon":
        return declared_anon_proof(replay["url"], owner=s["primary"], anon=s["anonymous"],
                                   base_url=replay["base_url"], template=template)
    common = {"owner": s["primary"], "attacker": s["secondary"], "template": template}
    if kind == "bola_update":
        return cross_user_update_proof(replay["collection_url"], method=replay.get("method", "PUT"), **common)
    if kind == "bola_delete":
        return cross_user_delete_proof(replay["collection_url"], **common)
    if kind == "forged_owner":
        return forged_owner_proof(replay["collection_url"], owner_id=str(replay["owner_id"]), **common)
    return None


async def _replayed(replay: dict[str, Any], s: dict[str, IdentitySession], ids: dict[str, str | None]) -> Any:
    """None when it cannot be replayed: a user it needs is missing, or can no longer be used."""
    used = [s["primary"], s["secondary"]]
    if replay.get("kind") == "unauth_read":
        used = [used[0] if ids["primary"] == str(replay.get("owner_id")) else used[1]]
    if any(session.is_anonymous for session in used):
        return None  # a visitor standing in for a test user would prove the wrong thing
    test = _build(replay, s, ids)
    try:
        return await run_proof(test) if test else None
    except SessionUnavailable as exc:
        logger.info("probe finding not replayed: %s", exc)
        return None


async def confirm_probe_findings(
    findings: list[dict[str, Any]],
    client: httpx.AsyncClient,
    primary_auth: dict[str, Any] | None,
    secondary_auth: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Return ``findings`` with every replayable one re-decided by the proof protocol."""
    sessions = {
        "primary": IdentitySession(identity_from_auth_config("primary", primary_auth), client),
        "secondary": IdentitySession(identity_from_auth_config("secondary", secondary_auth), client),
        "anonymous": IdentitySession(Identity("anonymous", role="anonymous"), client),
    }
    ids = {"primary": identity_of(primary_auth), "secondary": identity_of(secondary_auth)}
    seen: dict[str, Any] = {}
    out = []
    for finding in findings:
        replay = finding.get("replay")
        if not replay:
            out.append(finding)
            continue
        key = f"{replay.get('kind')}:{replay.get('method')}:{replay.get('url') or replay.get('collection_url')}"
        if key not in seen:
            seen[key] = await _replayed(replay, sessions, ids)
        out.append(_apply(finding, seen[key]))
    return one_per_flaw(out)


def _apply(finding: dict[str, Any], result: Any) -> dict[str, Any]:
    updated = {k: v for k, v in finding.items() if k != "replay"}
    if result is None:
        return {**updated, "proof_outcome": "not_replayable", "runtime_verified": False,
                "triage_tier": "needs_review"}
    proof = {"proof_outcome": result.outcome, "proof_reason": result.reason,
             "test_id": result.test.test_id, "evidence_bundle": result.to_finding_evidence()}
    if result.outcome == "confirmed":
        return {**updated, **proof, "runtime_verified": True}
    logger.info("probe finding not confirmed by proof protocol: %s (%s)", finding.get("title"), result.reason)
    if result.outcome == "not_vulnerable":  # the server said yes, but the effect was not seen
        updated["description"] = ("Not confirmed: the request was answered with a success code, but the check "
                                  "that followed did not show the effect. First reported as: " + str(finding.get("description")))
    return {**updated, **proof, "severity": "info", "runtime_verified": False, "triage_tier": "needs_review"}
