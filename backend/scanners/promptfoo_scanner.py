"""
promptfoo — eval harness for LLM prompts.

Used here as a regression suite: detect prompt-injection / jailbreak /
PII-leak failures against the project's prompt files. Activates only
when a `promptfooconfig.yaml` is present in the repo (project opt-in).

Install:
    npm i -g promptfoo
"""

import asyncio
import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List

from scanners.problems import json_of, scan_problem
from utils import scanner_proc

logger = logging.getLogger(__name__)

_OPT_IN = "FORTKNOXX_PROMPTFOO_TRUST_REPOSITORY"


class PromptfooScanner:
    """Wrapper for the `promptfoo` CLI."""

    def __init__(self) -> None:
        self.binary = shutil.which("promptfoo")

    async def is_available(self) -> bool:
        return self.binary is not None

    async def scan(self, repo_path: str) -> List[Dict]:
        if not await self.is_available():
            logger.warning("promptfoo not installed; skipping. Install: npm i -g promptfoo")
            return []

        config = _find_config(repo_path)
        if not config:
            logger.info("promptfoo: no promptfooconfig.{yaml,yml,json} in %s", repo_path)
            return []

        if os.environ.get(_OPT_IN) != "1":
            scan_problem(
                "promptfoo was not run: the repository's promptfooconfig can name code to execute. "
                f"Set {_OPT_IN}=1 only if you trust every scanned repository"
            )
            return []

        cmd = [self.binary, "eval", "-c", str(config), "--output", "-", "--no-progress-bar"]
        try:
            proc = await scanner_proc.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=repo_path,
                needs_network=True, checkout=repo_path,
            )
            stdout, stderr = await proc.communicate()
            # Exit 100 means that some prompt tests failed.
            result = subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
            payload = json_of(result, "promptfoo", ok=(0, 100)) or {}
        except Exception as exc:
            scan_problem("promptfoo failed: %s", exc)
            return []

        findings: List[Dict] = []
        for row in payload.get("results", {}).get("results", []):
            if row.get("success"):
                continue
            findings.append({
                "id": f"PROMPTFOO-{row.get('id', 'unknown')}",
                "title": f"Prompt eval failed: {row.get('description', row.get('id', 'case'))}",
                "description": row.get("response", {}).get("error", "") or row.get("gradingResult", {}).get("reason", ""),
                "severity": "high",
                "scanner": "promptfoo",
                "metadata": {
                    "prompt": row.get("prompt"),
                    "vars": row.get("vars"),
                },
            })
        return findings


def _find_config(repo_path: str):
    repo = Path(repo_path)
    for name in ("promptfooconfig.yaml", "promptfooconfig.yml", "promptfooconfig.json"):
        cfg = repo / name
        if cfg.exists():
            return cfg
    return None
