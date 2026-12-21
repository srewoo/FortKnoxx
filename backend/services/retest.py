"""Fix-and-retest loop (PRD F15 step 4, task 4.8).

After a fix, re-run only the proof tests that confirmed a finding:

* attack no longer works, baseline still fine (``not_vulnerable``) -> finding RESOLVED through the
  triage state machine, with the run stored on the finding;
* baseline fails or the oracle is invalid (``skipped`` / ``informational``) -> NOT closed, marked
  ``retest_inconclusive``: the app changed and a human must look;
* still ``confirmed`` (or ``likely``) -> stays open, the run is appended.

Production targets: write-type retests mutate data, so they need a stored ``verify`` approval.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx

from engines.api_testing.credential_store import CredentialCipher
from engines.api_testing.egress import EgressBlocked
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.identity_store import load_identities
from engines.api_testing.proof import ProofResult, run_proof
from engines.api_testing.retest import (
    RetestError,
    RetestRecord,
    build_retest,
    is_write_kind,
    retest_record_from_finding,
)
from engines.api_testing.routes import routes_for_files
from engines.api_testing.routes.model import Route
from services.api_catalog import normalise
from services.approvals import ApprovalError, require_approval
from services.finding_triage import TriageStatus as T
from services.finding_triage import effective_status, plan_transition

logger = logging.getLogger(__name__)

ClientFactory = Callable[[dict[str, Any]], httpx.AsyncClient]
_RETESTABLE = frozenset({T.NEW, T.OPEN, T.NEEDS_TRIAGE, T.CONFIRMED, T.REMEDIATION})
_PRE_CONFIRM = frozenset({T.NEW, T.OPEN, T.NEEDS_TRIAGE})
_MAX_FINDINGS = 1000


def _result(finding_id: str, outcome: str, reason: str, **extra: Any) -> dict[str, Any]:
    return {"finding_id": finding_id, "outcome": outcome, "reason": reason, **extra}


async def _transition(db: Any, finding: dict[str, Any], target: T, *, actor: str, reason: str) -> None:
    update, event = plan_transition(finding, target, actor=actor, reason=reason)
    await db.vulnerabilities.update_one({"id": finding["id"]}, {"$set": update})
    event["id"] = f"tev_{uuid.uuid4().hex}"
    await db.finding_triage_events.insert_one(dict(event))
    finding.update(update)


async def _resolve(db: Any, finding: dict[str, Any], test_id: str, actor: str) -> None:
    """Close through the existing state machine; OPEN/NEW/NEEDS_TRIAGE must pass CONFIRMED first."""
    if effective_status(finding) in _PRE_CONFIRM:
        await _transition(db, finding, T.CONFIRMED, actor=actor, reason="retest: finding was confirmed")
    await _transition(db, finding, T.RESOLVED, actor=actor, reason=f"retest passed: {test_id}")


def _run_doc(result: ProofResult) -> dict[str, Any]:
    return {"at": datetime.now(UTC).isoformat(), "outcome": result.outcome, "reason": result.reason,
            "test_id": result.test.test_id, "evidence": result.to_finding_evidence()}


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
        return _result(fid, "fixed", f"retest passed: {record.test_id}", proof_outcome=result.outcome)
    if result.outcome in ("confirmed", "likely"):
        await _store_run(db, fid, "still_vulnerable", run)
        return _result(fid, "still_vulnerable", result.reason, proof_outcome=result.outcome)
    await _store_run(db, fid, "retest_inconclusive", run)
    return _result(fid, "retest_inconclusive", result.reason, proof_outcome=result.outcome)


async def _retest_one(db: Any, repo: dict[str, Any], finding: dict[str, Any], *, by_name: dict[str, Identity],
                      client: httpx.AsyncClient, cache: dict[str, IdentitySession], authorization_id: str | None,
                      actor: str) -> dict[str, Any]:
    fid = finding["id"]
    try:
        record = retest_record_from_finding(finding)
        if is_write_kind(record.kind) and repo.get("target_environment") == "production":
            await require_approval(db, authorization_id, repo_id=repo["id"], environment="production",
                                   action="verify")
        test = build_retest(record, _sessions(record, by_name, client, cache))
        result = await run_proof(test)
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
    async with client_factory(repo) as client:
        for finding in runnable:
            results.append(await _retest_one(db, repo, finding, by_name=by_name, client=client, cache=cache,
                                             authorization_id=authorization_id, actor=actor))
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
