"""Clone a repository into a per-repo working directory for scanning."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess

from auth.principal import DEFAULT_TENANT, current_tenant

logger = logging.getLogger(__name__)

_FALLBACK_BRANCHES = ("main", "master", "develop", "dev")


def get_secure_clone_dir(repo_id: str) -> str | None:
    """Return the clone directory for ``repo_id``, or None if the id is unsafe."""
    if not repo_id or "/" in repo_id or "\\" in repo_id or ".." in repo_id:
        return None
    base_dir = os.environ.get("FORTKNOXX_CLONE_DIR", "/tmp/fortknoxx_repos")  # noqa: S108
    if not os.path.exists(base_dir):
        os.makedirs(base_dir, mode=0o700, exist_ok=True)
    # Two tenants can register the same public repository (same provider id).
    tenant = current_tenant()
    return os.path.join(base_dir, repo_id if tenant == DEFAULT_TENANT else f"{tenant}__{repo_id}")


def _auth_url(repo_url: str, token: str | None) -> str:
    if not token:
        return repo_url
    if "github.com" in repo_url:
        return repo_url.replace("https://", f"https://{token}@")
    if "gitlab.com" in repo_url:
        return repo_url.replace("https://", f"https://oauth2:{token}@")
    return repo_url


def _redact(text: str, token: str | None) -> str:
    # git normally strips credentials from its messages; this is the backstop
    return text.replace(token, "***") if token else text


def _reset_dir(path: str) -> None:
    if os.path.exists(path):
        shutil.rmtree(path)
    os.makedirs(path, exist_ok=True)


def _branch_candidates(branch: str | None) -> list[str]:
    """Requested branch first, then common defaults, without duplicates."""
    return list(dict.fromkeys(b for b in (branch, *_FALLBACK_BRANCHES) if b))


async def clone_repository(repo_url: str, token: str | None, branch: str | None, repo_id: str) -> str | None:
    """Shallow-clone ``repo_url``; falls back to common default branch names."""
    clone_dir = get_secure_clone_dir(repo_id)
    if not clone_dir:
        logger.error("Invalid repo_id for clone: %r", repo_id)
        return None
    try:
        _reset_dir(clone_dir)
        url = _auth_url(repo_url, token)
        last_error = ""
        for name in _branch_candidates(branch):
            cmd = ["git", "clone", "--depth", "1", "-b", name, url, clone_dir]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)  # noqa: S603
            if result.returncode == 0:
                if name != branch:
                    logger.warning("Branch %r not found, used %r instead", branch, name)
                logger.info("Cloned repository to %s (branch: %s)", clone_dir, name)
                return clone_dir
            last_error = _redact(result.stderr, token)
            _reset_dir(clone_dir)
        logger.error("Failed to clone repository with any branch. Last error: %s", last_error)
        return None
    except Exception as exc:  # noqa: BLE001 - clone failure is reported to the caller as None
        logger.error("Error cloning repository: %s", _redact(str(exc), token))
        return None
