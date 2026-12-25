"""CI-workflow security scanner (PRD Part II, task 1.2).

Build vs. buy:
  * GitHub Actions — zizmor (MIT, actively maintained) is the reference
    linter. When it is on PATH it is run with ``--offline`` (no repository
    content or action names leave the host) and its SARIF is parsed. When it
    is absent, FortKnoxx's built-in rules (``ci_rules_github``) run instead.
  * GitLab CI and Jenkins — no maintained linter covers the patterns, so the
    built-in rules (``ci_rules_gitlab_jenkins``) always run.

Install zizmor:  pipx install zizmor   (or: brew install zizmor)
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
from pathlib import Path
from typing import Any

from scanners.ci_rules_github import scan_github_workflow
from scanners.ci_rules_gitlab_jenkins import scan_gitlab_ci, scan_jenkinsfile, scan_runner_tokens
from scanners.read_locations import GITHUB_WORKFLOWS, GITLAB_CI_NAMES, JENKINSFILE
from utils import scanner_proc

logger = logging.getLogger(__name__)

_TIMEOUT_S = 300
_MAX_FILE_BYTES = 1_000_000
_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "vendor", "dist", "build"}
_SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def discover_ci_files(repo_path: str) -> dict[str, list[Path]]:
    """Group CI definition files by system. Paths are absolute."""
    root = Path(repo_path)
    found: dict[str, list[Path]] = {"github": [], "gitlab": [], "jenkins": []}
    workflows = root / GITHUB_WORKFLOWS
    if workflows.is_dir():
        found["github"] = sorted(p for p in workflows.iterdir() if p.suffix in (".yml", ".yaml"))
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            if name in GITLAB_CI_NAMES:
                found["gitlab"].append(Path(dirpath) / name)
            elif name == JENKINSFILE or name.endswith(".jenkinsfile"):
                found["jenkins"].append(Path(dirpath) / name)
    return found


def parse_zizmor_sarif(data: dict[str, Any], repo_path: str) -> list[dict[str, Any]]:
    root = os.path.realpath(repo_path)
    findings = []
    for run in data.get("runs") or []:
        for result in run.get("results") or []:
            loc = ((result.get("locations") or [{}])[0]).get("physicalLocation") or {}
            uri = str((loc.get("artifactLocation") or {}).get("uri") or "")
            absolute = os.path.realpath(uri if os.path.isabs(uri) else os.path.join(root, uri))
            rel = os.path.relpath(absolute, root) if absolute.startswith(root) else uri
            line = int((loc.get("region") or {}).get("startLine") or 1)
            rule = str(result.get("ruleId") or "zizmor")
            findings.append({
                "title": f"GitHub Actions: {rule}",
                "severity": _SARIF_LEVEL.get(str(result.get("level") or "warning"), "medium"),
                "category": "ci-workflow",
                "owasp_category": "A08:2021 - Software and Data Integrity Failures",
                "cwe": "CWE-1395",
                "description": str((result.get("message") or {}).get("text") or rule)[:1500],
                "file_path": rel,
                "line_start": line,
                "line_end": line,
                "rule_id": rule,
                "detected_by": "zizmor",
            })
    return findings


def _read(path: Path) -> str | None:
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


class CIWorkflowScanner:
    def __init__(self) -> None:
        self.zizmor_path = shutil.which("zizmor")

    async def is_available(self) -> bool:
        return True  # built-in rules always run; zizmor is an upgrade for GitHub

    async def _run_zizmor(self, repo_path: str) -> list[dict[str, Any]]:
        cmd = [self.zizmor_path, "--offline", "--format=sarif", repo_path]
        proc = await asyncio.to_thread(scanner_proc.run, cmd, capture_output=True, text=True, timeout=_TIMEOUT_S, needs_network=False, checkout=repo_path)
        # With --format=sarif zizmor exits 0 on success, whatever it found.
        if proc.returncode != 0:
            raise RuntimeError(f"zizmor exited {proc.returncode}: {proc.stderr[-300:]}")
        return parse_zizmor_sarif(json.loads(proc.stdout or "{}"), repo_path)

    def _builtin(self, repo_path: str, files: dict[str, list[Path]], use_github_rules: bool) -> list[dict]:
        rules = {
            "github": scan_github_workflow if use_github_rules else scan_runner_tokens,
            "gitlab": scan_gitlab_ci,
            "jenkins": scan_jenkinsfile,
        }
        out: list[dict[str, Any]] = []
        for system, paths in files.items():
            for path in paths:
                text = _read(path)
                if text is not None:
                    out += rules[system](os.path.relpath(path, repo_path), text)
        return out

    async def scan(self, repo_path: str) -> list[dict[str, Any]]:
        files = await asyncio.to_thread(discover_ci_files, repo_path)
        if not any(files.values()):
            return []
        use_zizmor = bool(self.zizmor_path and files["github"])
        findings = await asyncio.to_thread(self._builtin, repo_path, files, not use_zizmor)
        if use_zizmor:
            findings += await self._run_zizmor(repo_path)
        return findings
