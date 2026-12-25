"""Run Checkov without anything the scanned repository says about how to run it.

Checkov reads ``.checkov.yaml`` from the folder it scans, and that file can name
Python to download and import. No flag stops it: ``--config-file`` adds a file,
it does not replace the repository's.
"""

from __future__ import annotations

import os

from scanners.checkov_report import parse_checkov
from utils import scanner_proc
from utils.checkout_view import checkout_view, private_dir, without_names

CONFIG_NAMES = (".checkov.yaml", ".checkov.yml")


def _command(view: str, no_checks: str) -> list[str]:
    # "--directory=x", not "-d x": Checkov only looks for a configuration file
    # in the scanned folder when the path is an argument of its own.
    # Not --quiet: it drops the skipped checks and the names of unreadable files.
    return [
        "checkov", f"--directory={view}", "-o", "json",
        "--external-checks-dir", no_checks,
    ]  # fmt: skip


def _place(check: dict, view: str) -> dict:
    """Checkov reports paths relative to where it ran; the aggregator wants the repository's."""
    path = check.get("file_abs_path")
    relative = os.path.relpath(path, view) if path else str(check.get("file_path") or "").lstrip("/")
    return {**check, "repo_file_path": f"/{relative}", "file_abs_path": f"/{relative}"}


def run_checkov(repo_path: str) -> list[dict]:
    with checkout_view(repo_path, without_names(*CONFIG_NAMES)) as view, private_dir("checkov") as work:
        no_checks = os.path.join(work, "no-external-checks")
        os.mkdir(no_checks)
        result = scanner_proc.run(
            _command(view, no_checks), capture_output=True, text=True, timeout=600,
            needs_network=True, checkout=view, readable=[no_checks], cwd=work, writable=[work],
        )  # fmt: skip
        # Exit 1 = failed checks found; >1 = Checkov itself broke.
        if result.returncode not in (0, 1):
            raise RuntimeError(f"Checkov exited {result.returncode}: {result.stderr[:300]}")
        return [_place(check, view) for check in parse_checkov(result.stdout, view)]
