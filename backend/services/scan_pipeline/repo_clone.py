"""Download one commit of a repository into a working directory for scanning."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import subprocess

from auth.principal import DEFAULT_TENANT, current_tenant
from services.git_tokens import git_host
from utils import checkout_links, checkout_remotes, scanner_proc

logger = logging.getLogger(__name__)

GIT_TIMEOUT_S = 300
_SHA = re.compile(r"^[0-9a-f]{40}$")
# What git itself allows in a branch name, minus anything it could read as an option.
_REF = re.compile(r"^(?!-)(?!.*(\.\.|@\{|//))[\w./@+#=-]{1,255}$")
_REFUSED = (
    "Authentication failed",
    "could not read Username",
    "HTTP Basic",
    "error: 403",
    "error: 401",
    "not found",
)


class CloneError(RuntimeError):
    """The code could not be downloaded. The message is safe to show to the user."""


def clone_base_dir() -> str:
    # Absolute: tools start outside the worker's directory, where a relative path leads nowhere.
    base_dir = os.path.abspath(os.environ.get("FORTKNOXX_CLONE_DIR", "/tmp/fortknoxx_repos"))  # noqa: S108
    os.makedirs(base_dir, mode=0o700, exist_ok=True)
    return base_dir


def get_secure_clone_dir(name: str) -> str | None:
    """Return the working directory called ``name``, or None if the name is unsafe."""
    if not name or "/" in name or "\\" in name or ".." in name:
        return None
    # Two tenants can register the same public repository (same provider id).
    tenant = current_tenant()
    return os.path.join(clone_base_dir(), name if tenant == DEFAULT_TENANT else f"{tenant}__{name}")


def auth_url(repo_url: str, token: str | None) -> str:
    if not token or not repo_url.startswith("https://"):
        return repo_url
    # Anything that isn't GitHub is GitLab, hosted by GitLab or by the user.
    login = token if git_host(repo_url) == "github.com" else f"oauth2:{token}"
    return repo_url.replace("https://", f"https://{login}@", 1)


def remote_env(repo_url: str, token: str | None) -> dict[str, str]:
    """Makes git add the login by itself, so the token is in no file and no process list."""
    if (with_login := auth_url(repo_url, token)) == repo_url:
        return {}
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"url.{with_login}.insteadOf",
        "GIT_CONFIG_VALUE_0": repo_url,
    }


def refspec(ref: str | None) -> str:
    """The full name of a branch, commit or ``refs/...``; HEAD is the remote's default branch."""
    if not ref:
        return "HEAD"
    if _SHA.match(ref):
        return ref
    if not _REF.match(ref):
        raise CloneError("The branch name contains characters that are not allowed")
    return ref if ref.startswith("refs/") else f"refs/heads/{ref}"


def _explain(stderr: str, ref: str | None) -> str:
    if "couldn't find remote ref" in stderr or "not our ref" in stderr:
        return f"Branch or commit '{ref or 'HEAD'}' does not exist in the repository"
    if any(marker in stderr for marker in _REFUSED):
        return (
            "The Git server refused access. Check that the repository still exists and its token still works"
        )
    return "The code could not be downloaded from the Git server"


async def run_git(
    args: list[str],
    *,
    cwd: str,
    url: str = "",
    token: str | None = None,
    ref: str | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Run git off the event loop; raises CloneError with an explanation. Never logs the token."""
    fixed = {"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "LC_ALL": "C"}
    env = {**(env or {}), **fixed, **remote_env(url, token)}
    try:
        result = await asyncio.to_thread(
            scanner_proc.run,
            ["git", *args],
            cwd=cwd,
            checkout=cwd,
            repo_writable=True,
            needs_network=args[0] in ("fetch", "ls-remote", "push"),
            extra_env=env,
            capture_output=True,
            timeout=GIT_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        raise CloneError("The Git server took too long to send the code") from exc
    except scanner_proc.ScanProcessesStopped as exc:
        raise CloneError("The scan was stopped while the code was being downloaded") from exc
    # Not text=True: that turns a lone carriage return into a new line and so shifts line numbers.
    stdout, stderr = (out.decode("utf-8", "replace") for out in (result.stdout, result.stderr))
    if result.returncode != 0:
        logger.error(
            "git %s failed: %s",
            args[0],
            stderr.replace(token, "***")[-500:] if token else stderr[-500:],
        )
        raise CloneError(_explain(stderr, ref))
    return stdout


async def clone_repository(
    repo_url: str, token: str | None, ref: str | None, name: str, *, has_wanted_history: bool = True
) -> str:
    """Check out ``ref`` (branch or commit), without history, into a new directory called ``name``.

    A missing branch is an error: scanning another one instead would report on
    code nobody asked about. The token is not written to disk. Scanners may
    download the earlier commits later on, unless ``has_wanted_history`` is False.
    """
    path = get_secure_clone_dir(name)
    if not path:
        raise CloneError("Invalid repository id")
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    try:
        wanted = refspec(ref)
        await run_git(["init", "-q"], cwd=path)
        fetch = ["fetch", "-q", "--depth", "1", "--no-tags", "--", repo_url, wanted]
        await run_git(fetch, cwd=path, url=repo_url, token=token, ref=ref)
        await run_git(["checkout", "-q", "--detach", "FETCH_HEAD"], cwd=path)
        await asyncio.to_thread(checkout_links.strip_links, path)  # before any tool or parser
    except BaseException:
        shutil.rmtree(path, ignore_errors=True)
        raise
    checkout_remotes.remember(
        path, checkout_remotes.Remote(repo_url, wanted, remote_env(repo_url, token), has_wanted_history)
    )
    logger.info("Checked out %s of the repository to %s", wanted, path)
    return path


async def head_commit(path: str) -> str:
    return (await run_git(["rev-parse", "HEAD"], cwd=path)).strip()
