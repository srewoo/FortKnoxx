"""Fix-and-retest loop (PRD F15 step 4, task 4.8).

After a fix, re-run only the proof tests that confirmed a finding:

* attack no longer works, baseline still fine (``not_vulnerable``) -> finding RESOLVED through the
  triage state machine, with the run stored on the finding. If it blocks the release gate and the
  caller may not dismiss such findings alone, this is only a request (services.dismissal_review);
* baseline fails or the oracle is invalid (``skipped`` / ``informational``) -> NOT closed, marked
  ``retest_inconclusive``: the app changed and a human must look;
* still ``confirmed`` (or ``likely``) -> stays open, the run is appended.

Production targets: write-type retests mutate data, so they need a stored ``verify`` approval.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx

from auth.principal import Principal, current_principal
from engines.api_testing.credential_store import CredentialCipher
from engines.api_testing.egress import EgressBlocked
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.identity_store import load_identities
from engines.api_testing.login_gate import run_signed_in, verify_all
from engines.api_testing.proof import ProofResult, run_proof
from engines.api_testing.retest import (
    RetestError,
    RetestRecord,
    build_retests,
    is_write_kind,
    retest_record_from_finding,
)
from engines.api_testing.routes import routes_for_files
from engines.api_testing.routes.model import Route
from engines.api_testing.verify_login import VerifyContext
from services.api_catalog import known_routes, normalise
from services.approvals import ApprovalError, require_approval
from services.dismissal_review import plan_dismissal
from services.finding_triage import TriageStatus as T
from services.finding_triage import effective_status, pending_dismissal, plan_transition
from services.live_authorization import proof_needed
from services.production_targets import targets_production
from services.review_events import dismissal_requested
from services.triage_effects import record_event

logger = logging.getLogger(__name__)

ClientFactory = Callable[[dict[str, Any]], httpx.AsyncClient]
_RETESTABLE = frozenset({T.NEW, T.OPEN, T.NEEDS_TRIAGE, T.CONFIRMED, T.REMEDIATION})
_PRE_CONFIRM = frozenset({T.NEW, T.OPEN, T.NEEDS_TRIAGE})
_MAX_FINDINGS = 1000
_NOT_AUTOMATIC = "this finding cannot be re-verified automatically"


def _result(finding_id: str, outcome: str, reason: str, **extra: Any) -> dict[str, Any]:
    return {"finding_id": finding_id, "outcome": outcome, "reason": reason, **extra}


async def _transition(db: Any, finding: dict[str, Any], target: T, *, actor: str, reason: str) -> None:
    update, event = plan_transition(finding, target, actor=actor, reason=reason)
    if target == T.RESOLVED:
        # A proof that passes is not a second person: its caller asks like anyone else (ADR-020).
        principal = current_principal() or Principal(token_id=actor)
        update.update(await plan_dismissal(db, finding, target, principal, reason))
        event["actor"] = principal.token_id
    record, action = update.get("dismissal"), "finding.triaged"
    if record and record["state"] == "pending":
        event.update(dismissal="requested", dismissal_id=record["id"])
        action = "finding.dismissal_requested"
    await db.vulnerabilities.update_one({"id": finding["id"]}, {"$set": update})
    await record_event(db, event, action, {k: event[k] for k in ("from", "to", "reason", "actor")})
    finding.update(update)
    await dismissal_requested(db, finding, record)


async def _resolve(db: Any, finding: dict[str, Any], test_id: str, actor: str) -> None:
    """Close through the existing state machine; OPEN/NEW/NEEDS_TRIAGE must pass CONFIRMED first."""
    if effective_status(finding) in _PRE_CONFIRM:
        await _transition(db, finding, T.CONFIRMED, actor=actor, reason="retest: finding was confirmed")
    await _transition(db, finding, T.RESOLVED, actor=actor, reason=f"retest passed: {test_id}")


def _run_doc(result: ProofResult) -> dict[str, Any]:
    return {"at": datetime.now(UTC).isoformat(), "outcome": result.outcome, "reason": result.reason,
            "test_id": result.test.test_id, "evidence": result.to_finding_evidence()}


def _not_run(record: RetestRecord, reason: str) -> dict[str, Any]:
    return {"at": datetime.now(UTC).isoformat(), "outcome": "skipped", "reason": reason,
            "test_id": record.test_id, "evidence": None}


async def _context(db: Any, repo: dict[str, Any], findings: list[dict[str, Any]]) -> VerifyContext:
    """Where a login can be proven: the known routes and the pages the findings are about."""
    paths = [path for finding in findings for path in _finding_paths(finding)]
    routes = await known_routes(db, repo["id"])
    routes += [("GET", p) for p in dict.fromkeys([*paths, *(p.rsplit("/", 1)[0] for p in paths)]) if p]
    base = str(repo.get("target_url") or repo.get("dast_url") or "")
    return VerifyContext(base, routes, repo.get("target_environment") == "production")


async def _store_run(db: Any, finding_id: str, status: str, run: dict[str, Any]) -> None:
    await db.vulnerabilities.update_one(
        {"id": finding_id}, {"$set": {"retest_status": status, "retest_last_at": run["at"]},
                             "$push": {"retest_runs": run}})


def _sessions(record: RetestRecord, by_name: dict[str, Identity], client: httpx.AsyncClient,
              cache: dict[str, IdentitySession]) -> dict[str, IdentitySession]:
    out = {"anon": IdentitySession(Identity("anonymous", role="anonymous"), client)}
    for role, name in record.identities.items():
        if name not in by_name:
            raise RetestError(f"identity {name!r} is not stored for this repository")
        out[role] = cache.setdefault(name, IdentitySession(by_name[name], client))
    return out


async def _decide(db: Any, finding: dict[str, Any], record: RetestRecord, result: ProofResult,
                  actor: str) -> dict[str, Any]:
    run = _run_doc(result)
    fid = finding["id"]
    if result.outcome == "not_vulnerable":
        await _resolve(db, finding, record.test_id, actor)
        await _store_run(db, fid, "fixed", run)
        waiting = pending_dismissal(finding) is not None
        note = "; it stays in the release gate until a reviewer approves" if waiting else ""
        return _result(fid, "fixed", f"retest passed: {record.test_id}{note}",
                       proof_outcome=result.outcome, dismissal_pending=waiting)
    if result.outcome in ("confirmed", "likely"):
        await _store_run(db, fid, "still_vulnerable", run)
        return _result(fid, "still_vulnerable", result.reason, proof_outcome=result.outcome)
    await _store_run(db, fid, "retest_inconclusive", run)
    return _result(fid, "retest_inconclusive", result.reason, proof_outcome=result.outcome)


async def _refusal(db: Any, repo: dict[str, Any], record: RetestRecord, authorization_id: str | None) -> str | None:
    """Why a proof that writes may not be replayed; raises ``ApprovalError`` for production."""
    if not is_write_kind(record.kind):
        return None
    if await targets_production(db, repo):
        await require_approval(db, authorization_id, repo_id=repo["id"], environment="production",
                               action="verify")
    return await proof_needed(db, repo, str(repo.get("target_url") or repo.get("dast_url") or ""))


def _weakest(results: list[ProofResult]) -> ProofResult:
    """The result that decides: still flawed, else undecided, else fixed."""
    rank = {"confirmed": 0, "likely": 1, "not_vulnerable": 3}
    return min(results, key=lambda r: rank.get(r.outcome, 2))


async def _retest_one(db: Any, repo: dict[str, Any], finding: dict[str, Any], *, by_name: dict[str, Identity],
                      client: httpx.AsyncClient, cache: dict[str, IdentitySession], authorization_id: str | None,
                      actor: str, context: VerifyContext) -> dict[str, Any]:
    fid = finding["id"]
    try:
        record = retest_record_from_finding(finding)
    except RetestError as exc:
        return _result(fid, "not_retestable", f"{_NOT_AUTOMATIC}: {exc}")
    try:
        if refusal := await _refusal(db, repo, record, authorization_id):
            return _result(fid, "refused", refusal)
        sessions = _sessions(record, by_name, client, cache)
        tests = build_retests(record, sessions)
        await verify_all(sessions, context)
        unverified = [s for s in sessions.values() if s.login_record.blocked]
        if unverified:  # a refusal seen by a user who is not signed in must never close a finding
            names = " and ".join(s.display_name for s in unverified)
            reason = f"login for {names} could not be verified. {unverified[0].login_record.reason}"
            await _store_run(db, fid, "retest_inconclusive", _not_run(record, reason))
            return _result(fid, "retest_inconclusive", reason)
        result = _weakest([await run_signed_in(test, run_proof) for test in tests])
    except ApprovalError as exc:
        return _result(fid, "refused", str(exc))
    except RetestError as exc:
        return _result(fid, "not_retestable", str(exc))
    except (httpx.HTTPError, EgressBlocked) as exc:
        logger.warning("retest of %s could not run: %s", fid, exc)
        return _result(fid, "retest_inconclusive", f"request failed: {type(exc).__name__}")
    return await _decide(db, finding, record, result, actor)


def _eligible(finding: dict[str, Any]) -> str | None:
    """Reason a finding cannot be retested, or ``None``."""
    if effective_status(finding) not in _RETESTABLE:
        return f"finding is {effective_status(finding).value}, not open"
    if not finding.get("proof_outcome") and not finding.get("retest"):
        return f"{_NOT_AUTOMATIC}: it has no stored request to replay"
    if finding.get("proof_outcome") != "confirmed":
        return "finding was not confirmed by the proof protocol"
    return None


async def retest_findings(
    db: Any,
    repo_id: str,
    finding_ids: list[str] | None = None,
    *,
    client_factory: ClientFactory,
    cipher: CredentialCipher,
    authorization_id: str | None = None,
    actor: str = "retest",
) -> list[dict[str, Any]]:
    """Retest open confirmed findings of ``repo_id`` (all, or just ``finding_ids``)."""
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    if not repo:
        raise LookupError("repository not found")
    query: dict[str, Any] = {"repo_id": repo_id}
    if finding_ids is not None:
        query["id"] = {"$in": list(finding_ids)}
    rows = await db.vulnerabilities.find(query, {"_id": 0}).to_list(_MAX_FINDINGS)
    results = [_result(i, "not_found", "finding not found in this repository")
               for i in (finding_ids or []) if i not in {r["id"] for r in rows}]
    runnable = []
    for finding in rows:
        reason = _eligible(finding)
        if reason and finding_ids is not None:
            results.append(_result(finding["id"], "not_retestable", reason))
        elif not reason and (finding_ids is not None or finding.get("retest") or finding.get("test_id")):
            runnable.append(finding)
    if not runnable:
        return results
    by_name = {i.name: i for i in await load_identities(db, repo_id, cipher)}
    cache: dict[str, IdentitySession] = {}
    context = await _context(db, repo, runnable)
    async with client_factory(repo) as client:
        for finding in runnable:
            results.append(await _retest_one(db, repo, finding, by_name=by_name, client=client, cache=cache,
                                             authorization_id=authorization_id, actor=actor, context=context))
    return results


# ------------------------------------------------------------- after a merge

def _matches(route_tpl: str, candidate: str) -> bool:
    pattern = re.escape(normalise(route_tpl)).replace(re.escape("{id}"), "[^/]+")
    return bool(re.fullmatch(pattern, candidate) or re.search(pattern + "$", candidate))


def _finding_paths(finding: dict[str, Any]) -> list[str]:
    try:
        record = retest_record_from_finding(finding)
    except RetestError:
        return []
    p = record.params
    paths = [normalise(str(p["template"]))] if p.get("template") else []
    for key in ("url", "collection_url"):
        if p.get(key):
            paths.append(normalise(urlparse(str(p[key])).path))
    return paths


async def retest_after_merge(
    db: Any,
    repo_id: str,
    changed_files: list[str],
    *,
    client_factory: ClientFactory,
    cipher: CredentialCipher,
    authorization_id: str | None = None,
    actor: str = "ci",
) -> list[dict[str, Any]]:
    """Retest findings whose route is served by a file the merge changed (CI/webhook entry point)."""
    docs = await db.api_code_routes.find({"repo_id": repo_id}, {"_id": 0}).to_list(20000)
    routes = [Route(d["method"], d["template"], d["file"], int(d.get("line") or 0), str(d.get("framework") or ""))
              for d in docs if d.get("file") and d.get("template")]
    templates = [r.template for r in routes_for_files(routes, changed_files)]
    if not templates:
        return []
    rows = await db.vulnerabilities.find({"repo_id": repo_id}, {"_id": 0}).to_list(_MAX_FINDINGS)
    ids = [f["id"] for f in rows
           if _eligible(f) is None and any(_matches(t, p) for t in templates for p in _finding_paths(f))]
    if not ids:
        return []
    return await retest_findings(db, repo_id, ids, client_factory=client_factory, cipher=cipher,
                                 authorization_id=authorization_id, actor=actor)
