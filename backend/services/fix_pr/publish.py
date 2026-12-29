"""From a verified patch to a draft pull request, saying what was left behind if it stops half way."""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from typing import Any

import httpx

from services.fix_verification import verify_fix
from services.scan_pipeline.persist import cleanup
from services.scan_pipeline.repo_clone import CloneError, clone_repository, head_commit

from . import branch as git
from . import host, proposals, text


class PublishError(RuntimeError):
    """No pull request was opened. The message is safe to show and says what exists on the host."""

    def __init__(self, message: str, *, status: int = 409) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class _Job:
    db: Any
    finding: dict[str, Any]
    proposal: dict[str, Any]
    target: host.Target
    token: str
    base: str
    record_id: str
    branch: str


def _job(db: Any, finding: dict, repo: dict, proposal: dict, token: str | None) -> _Job:
    if (proposal.get("verification") or {}).get("status") != "verified":
        raise PublishError("Only a patch the scanner no longer reports the finding on can be proposed")
    if proposals.patch_hash(str(proposal.get("diff"))) != proposal.get("patch_hash"):
        raise PublishError("The stored patch is not the patch that was shown. Ask for a new one")
    target = host.target_for(repo)
    if not token:
        raise PublishError(f"This repository has no Git token. {host.PERMISSIONS[target.kind]}")
    key = proposals.patch_hash(f"{finding['id']}:{proposal['patch_hash']}")
    name = f"fortknoxx/proposed-{key[:16]}"
    return _Job(db, finding, proposal, target, token, repo.get("branch") or "main", key, name)


async def _keep(job: _Job, **fields: Any) -> None:
    key = {"record_id": job.record_id}
    about = {"repo_id": job.finding["repo_id"], "finding_id": job.finding["id"], "branch": job.branch,
             "patch_hash": job.proposal["patch_hash"]}  # fmt: skip
    await job.db.fix_pull_requests.update_one(key, {"$set": about | fields}, upsert=True)


async def _commit(job: _Job, checkout: str) -> tuple[str, str]:
    """``(commit, head)``: the patch on the head of the target branch, checked again if that moved."""
    path = str(job.finding.get("file_path"))
    head = await head_commit(checkout)
    if head != job.proposal["base_commit"]:
        again = await verify_fix(job.finding, checkout, job.proposal["diff"])
        if again["status"] != "verified":
            raise PublishError(
                f"The branch {job.base} has moved and the patch could not be confirmed on it: "
                f"{again['reason']}. Ask for a new patch"
            )
    message = text.commit_message(job.finding)
    return await git.commit_patch(checkout, job.proposal["diff"], path, message), head


async def _left(job: _Job, checkout: str) -> str:
    try:
        there = await git.remote_head(checkout, job.target.git_url, job.token, job.branch)
    except CloneError:
        return f"Whether the branch {job.branch} was left on the host could not be checked."
    return f"The branch {job.branch} was left on the host." if there else "Nothing was left on the host."


async def _push(job: _Job, checkout: str, commit: str) -> None:
    await _keep(job, state="pushing", commit_sha=commit)
    try:
        await git.push_new(checkout, job.target.git_url, job.token, commit, job.branch)
    except CloneError as exc:
        raise PublishError(
            f"The Git server did not accept the new branch. {await _left(job, checkout)} "
            f"{host.PERMISSIONS[job.target.kind]}",
            status=502,
        ) from exc
    await _keep(job, state="pushed")


async def _branch_on_host(job: _Job, checkout: str, record: dict) -> tuple[str, str]:
    """Make the branch, or recognise the one an earlier attempt of ours left there."""
    there = await git.remote_head(checkout, job.target.git_url, job.token, job.branch)
    if there and there == record.get("commit_sha"):
        return there, str(record.get("head_sha") or job.proposal["base_commit"])
    commit, head = await _commit(job, checkout)
    if there and there != commit:
        raise PublishError(
            f"A branch named {job.branch} already exists on the host with other content. FortKnoxx "
            "never writes to an existing branch: delete or rename it, then try again"
        )
    await _keep(job, head_sha=head)
    if not there:
        await _push(job, checkout, commit)
    return commit, head


async def _request(job: _Job, commit: str, head: str) -> host.Opened:
    async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
        if found := await host.find(client, job.target, job.token, job.branch):
            return found
        try:
            return await host.create(
                client, job.target, job.token, branch=job.branch, base=job.base,
                title=text.title(job.finding), body=text.body(job.finding, job.proposal, head),
            )  # fmt: skip
        except host.HostError:
            # Two clicks at once: the other one may just have opened it.
            if found := await host.find(client, job.target, job.token, job.branch):
                return found
            raise


async def _open(job: _Job, checkout: str, record: dict) -> host.Opened:
    commit, head = await _branch_on_host(job, checkout, record)
    try:
        return await _request(job, commit, head)
    except host.HostError as exc:
        raise PublishError(
            f"No pull request was confirmed. {exc} The branch {job.branch} was left on the host: "
            "try again to finish, or delete it",
            status=502,
        ) from exc


async def open_pull_request(
    db: Any, *, finding: dict, repo: dict, proposal: dict, token: str | None
) -> dict[str, Any]:
    """The record of the request: the existing one when this patch was proposed before."""
    try:
        job = _job(db, finding, repo, proposal, token)
        record = await db.fix_pull_requests.find_one({"record_id": job.record_id}, {"_id": 0}) or {}
        if record.get("state") == "opened":
            return record
        git.check_patch(proposal["diff"], str(finding.get("file_path")))
        name = f"{repo['id']}-pr-{uuid.uuid4().hex[:8]}"
        checkout = await clone_repository(job.target.git_url, job.token, job.base, name)
    except (git.Refused, host.HostError) as exc:
        raise PublishError(str(exc)) from exc
    except CloneError as exc:
        raise PublishError(f"{exc}. Nothing was written to the host", status=502) from exc
    try:
        opened = await _open(job, checkout, record)
    except git.Refused as exc:
        raise PublishError(f"{exc}. Nothing was written to the host") from exc
    except CloneError as exc:
        raise PublishError(f"{exc}. No pull request was opened", status=502) from exc
    finally:
        cleanup(checkout)
    found = {k: v for k, v in asdict(opened).items() if k not in ("head_sha", "state")}
    await _keep(job, state="opened", **found)
    return await db.fix_pull_requests.find_one({"record_id": job.record_id}, {"_id": 0})
