"""Turn a patch into one commit and put it on a branch that did not exist before."""

from __future__ import annotations

import posixpath
import tempfile

from engines.triage.llm_evidence import check_diff_scope
from services import fix_patch
from services.scan_pipeline.repo_clone import CloneError, run_git

_IDENTITY = "FortKnoxx"
_EMAIL = "fortknoxx@users.noreply.invalid"
# Folders and files that decide what runs, who must review, or what a scan reports.
_FOLDERS = frozenset(
    ".git .github .gitlab .circleci .buildkite .husky .githooks .azure-pipelines .fortknoxx".split()
)
_FILES = frozenset(
    "codeowners .gitmodules .gitattributes jenkinsfile .travis.yml azure-pipelines.yml .drone.yml "
    "bitbucket-pipelines.yml .pre-commit-config.yaml lefthook.yml appveyor.yml cloudbuild.yaml".split()
)


class Refused(ValueError):
    """The patch may not be proposed. The message is safe to show."""


def protected(path: str) -> bool:
    *folders, name = path.casefold().split("/")
    hook = bool(folders) and folders[-1] == "hooks" and name.startswith(("pre-", "post-", "commit-msg"))
    return hook or bool(_FOLDERS & {*folders, name}) or name in _FILES or name.endswith(".gitlab-ci.yml")


def check_patch(diff: str, path: str) -> None:
    """Refuse before anything is downloaded. ``commit_patch`` checks what git really staged."""
    if not path or posixpath.isabs(path) or posixpath.normpath(path) != path or path.startswith(".."):
        raise Refused("The finding's file is not a path inside the repository")
    if protected(path):
        raise Refused("FortKnoxx does not propose changes to CI files, code owners, hooks or Git's own files")
    try:
        fix_patch.refuse_other_changes(diff)
    except fix_patch.PatchError as exc:
        raise Refused(str(exc)) from exc
    if why := check_diff_scope(diff, path):
        raise Refused(f"The patch may only change the finding's file: {why}")


def _only_an_edit_of(raw: str, path: str) -> bool:
    """``git diff --raw -z``: one regular file, modified, with the same mode."""
    parts = raw.split("\0")
    if len(parts) != 3 or parts[1] != path:
        return False
    before, after, _, _, status = parts[0].lstrip(":").split()
    return status == "M" and before == after and before in ("100644", "100755")


async def commit_patch(checkout: str, diff: str, path: str, message: str) -> str:
    """The commit id. The same head, patch and message always give the same one."""
    with tempfile.NamedTemporaryFile("w", suffix=".patch", dir=checkout) as patch:
        patch.write(diff if diff.endswith("\n") else diff + "\n")
        patch.flush()
        try:
            await run_git(["apply", "--index", "--whitespace=nowarn", patch.name], cwd=checkout)
        except CloneError as exc:
            raise Refused("The patch does not apply to the code on the branch") from exc
    staged = await run_git(["diff", "--cached", "--raw", "-z", "--no-renames", "--no-abbrev"], cwd=checkout)
    if not _only_an_edit_of(staged, path):
        raise Refused("The patch changes more than the content of the finding's file")
    date = (await run_git(["log", "-1", "--format=%cI"], cwd=checkout)).strip()
    who = {f"GIT_{role}_{key}": value for role in ("AUTHOR", "COMMITTER")
           for key, value in (("NAME", _IDENTITY), ("EMAIL", _EMAIL), ("DATE", date))}  # fmt: skip
    commit = ["commit", "-q", "--no-verify", "--no-gpg-sign", "-m", message]
    await run_git(commit, cwd=checkout, env=who)
    return (await run_git(["rev-parse", "HEAD"], cwd=checkout)).strip()


async def remote_head(checkout: str, url: str, token: str, branch: str) -> str | None:
    args = ["ls-remote", "--", url, f"refs/heads/{branch}"]
    listed = await run_git(args, cwd=checkout, url=url, token=token)
    return listed.split()[0] if listed.strip() else None


async def push_new(checkout: str, url: str, token: str, commit: str, branch: str) -> None:
    """Create ``branch``. An empty lease means "only if it does not exist": nothing can be overwritten."""
    ref = f"refs/heads/{branch}"
    args = ["push", "-q", f"--force-with-lease={ref}:", "--", url, f"{commit}:{ref}"]
    await run_git(args, cwd=checkout, url=url, token=token)
