"""Checkov's view of one file: what it failed or skipped, and what it evaluated at all."""

from __future__ import annotations

import json
from pathlib import Path

from utils import scanner_proc


class CheckovUnreadable(RuntimeError):
    """Checkov produced nothing that says anything about the file."""


def resource_of(check: dict) -> str:
    """The resource a check looked at. Dockerfile ids end in the instruction, which is dropped."""
    resource = str(check.get("resource") or "")
    if resource.startswith("/") and "dockerfile" in resource.lower():
        return resource.rsplit(".", 1)[0]
    return resource


def file_checks(workspace: str, name: str, timeout_s: int) -> list[dict]:
    """Every check Checkov ran on the file: passed, failed and skipped."""
    # Not --quiet: it drops the skipped and passed checks needed here.
    done = scanner_proc.run(
        ["checkov", "-d", workspace, "-o", "json"],
        capture_output=True, text=True, timeout=timeout_s, needs_network=True, checkout=workspace,
    )  # fmt: skip
    if done.returncode not in (0, 1) or not done.stdout.strip():
        raise CheckovUnreadable(f"Checkov exited {done.returncode}: {done.stderr.strip()[:300]}")
    data = json.loads(done.stdout)
    results = [r.get("results") or {} for r in (data if isinstance(data, list) else [data])]
    kinds = ("failed_checks", "skipped_checks", "passed_checks")
    checks = [c for r in results for k in kinds for c in r.get(k) or []]
    seen = [c for c in checks if Path(str(c.get("file_path"))).name == name]
    if not seen:
        raise CheckovUnreadable("Checkov evaluated nothing in the file, so it may no longer recognise it")
    return seen
