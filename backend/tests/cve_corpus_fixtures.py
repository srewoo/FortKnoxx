"""Local git repositories for the CVE-corpus tests. Nothing here touches the network."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_GIT_ENV = {
    "PATH": os.environ.get("PATH", ""),
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
}

VULNERABLE_PY = "import yaml\n\n\ndef load(text):\n    return yaml.load(text, Loader=yaml.Loader)\n"
FIXED_PY = "import yaml\n\n\ndef load(text):\n    return yaml.safe_load(text)\n"


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), *args], env=_GIT_ENV, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def commit(repo: Path, files: dict[str, str]) -> str:
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "change")
    return git(repo, "rev-parse", "HEAD")


def origin(path: Path) -> Path:
    path.mkdir(parents=True)
    git(path, "init", "-q")
    git(path, "config", "uploadpack.allowAnySHA1InWant", "true")
    return path


def entry(repo: Path, vulnerable: str, fixed: str, **changes: object) -> dict:
    base = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "language": "python",
        "repository": repo.as_uri(),
        "vulnerable_commit": vulnerable,
        "fix_commit": fixed,
        "cwe": "CWE-502",
        "file": "app.py",
        "lines": [[5, 5]],
        "licence": "MIT",
        "verified": "local fixture",
    }
    return {**base, **changes}
