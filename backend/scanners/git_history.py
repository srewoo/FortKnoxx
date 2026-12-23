"""Secrets that were deleted from the code but are still in its Git history."""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path
from typing import Any

from engines.triage.placeholder_secrets import is_test_file, only_harmless_values
from engines.triage.secret_tier import secret_format
from scanners.problems import scan_problem
from utils import checkout_remotes
from utils.scanner_env import scanner_env

_FETCH_TIMEOUT_S = 900
# Checksums look like keys to a pattern.
_CHECKSUM_FILE = re.compile(
    r"(^|/)(go\.sum|yarn\.lock|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|poetry\.lock|uv\.lock"
    r"|Pipfile\.lock|Cargo\.lock|Gemfile\.lock|composer\.lock|flake\.lock|Podfile\.lock)$"
)


def fetch_history(repo_path: str) -> None:
    """Scans clone only the latest commit; fetch the others. Without them only the current code is checked."""

    remote = checkout_remotes.find(repo_path)
    env = scanner_env(**(remote.env if remote else {}))

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        cmd = ["git", "-C", repo_path, *args]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=_FETCH_TIMEOUT_S, env=env)  # noqa: S603

    if git("rev-parse", "--is-shallow-repository").stdout.strip() != "true":
        return
    if remote and not remote.has_wanted_history:
        return
    source = [remote.url, remote.ref] if remote else ["origin"]
    try:
        result = git("fetch", "--unshallow", "--quiet", *source)
    except subprocess.TimeoutExpired:
        scan_problem("The Git history was not checked for secrets: downloading it took too long")
        return
    if result.returncode != 0:
        # git's message can contain the remote URL and with it the access token.
        reason = re.sub(r"//[^@/\s]+@", "//***@", result.stderr.strip())
        reason = " ".join(line for line in reason.splitlines() if not line.startswith("remote:"))[-200:]
        scan_problem(f"The Git history was not checked for secrets: {reason}")


def merge_copies(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One finding per old secret, however many files it was in; none if it only moved to another file."""
    # A copy that counts comes before one that was suppressed.
    findings = sorted(findings, key=lambda f: "suppressed_reason" in f)
    current = {f["_hash"] for f in findings if not f.get("in_history")}
    findings = [f for f in findings if not (f.get("in_history") and f["_hash"] in current)]
    for finding in findings:
        del finding["_hash"]
    merged: dict[str, dict[str, Any]] = {}
    for finding in findings:
        key = finding.get("dedup_key") or f"current-{len(merged)}"
        first = merged.setdefault(key, finding)
        if first is not finding and first["description"].count("Also in") < 20:
            first["description"] += f"\n\nAlso in {finding['file_path']}"
    return list(merged.values())


def _why_harmless(finding: dict[str, Any], secret: str, *, in_history: bool) -> str | None:
    if finding.get("verified") or finding["known_format"]:
        return None
    if _CHECKSUM_FILE.search(finding["file_path"]) and "://" not in secret:
        return "a checksum in a lock file"
    # If the provider couldn't be asked, nothing speaks against the key but its spelling.
    if in_history and not finding.get("verification_failed"):
        quoted = '"' + secret.replace('"', "") + '"'
        if only_harmless_values(quoted, in_test_file=is_test_file(finding["file_path"])):
            return "placeholder: the value is a dummy or a name"
    return None


def place(finding: dict[str, Any], secret: str, commit: str, repo_path: str) -> dict[str, Any]:
    """Point a TruffleHog finding at the current code, or mark it as history.

    TruffleHog gives the line in the commit that added the secret, which says
    nothing about where, or whether, it is in the code today.
    """
    path = finding["file_path"]
    digest = hashlib.sha256(secret.encode()).hexdigest()[:16]
    finding = {**finding, **secret_format(secret), "_hash": digest}
    try:
        text = (Path(repo_path) / path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    position = text.find(secret) if secret else -1
    if why := _why_harmless(finding, secret, in_history=position < 0):
        finding["suppressed_reason"] = why
    if position >= 0:
        line = text.count("\n", 0, position) + 1
        return {**finding, "line_start": line, "line_end": line}
    return {
        **finding,
        "title": f"{finding['title']} (deleted, but still in the Git history)",
        "description": f"Added in commit {commit[:12]}. Deleting a secret from the code does not remove it from the "
        f"history: anyone with access to the repository can still read it. Replace the key.\n\n{finding['description']}",
        "code_snippet": f"{finding['code_snippet']} (commit {commit[:12]})",
        "line_start": 0,
        "line_end": 0,
        "in_history": True,
        "dedup_key": finding["_hash"],
    }
