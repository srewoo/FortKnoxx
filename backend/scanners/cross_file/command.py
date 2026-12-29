"""The Opengrep command line. Limits are constants until someone needs to tune them."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

RULES = Path(__file__).resolve().parents[2] / "rules" / "crossfile"
DEPTH = 5  # calls followed from a source towards a sink (the engine's default is 3)
INTERFILE_TIMEOUT_S = 120  # per rule; the only limit on the cross-file search (--timeout is not)
FILE_TIMEOUT_S = 30
MAX_MEMORY_MB = 4096
JOBS = 2
# Fixed here: nothing in the scanned repository may narrow what is read.
EXCLUDED = ("node_modules", "vendor", "dist", "build", "target", ".git")


def binary() -> str:
    return os.environ.get("FORTKNOXX_OPENGREP_BIN") or "opengrep"


def rules_file(language: str) -> Path:
    return RULES / f"{language}.yaml"


def ruleset_digest() -> str:
    digest = hashlib.sha256()
    for path in sorted(RULES.glob("*.yaml")):
        digest.update(path.read_bytes())
    return digest.hexdigest()


def build(engine: str, rules: Path) -> list[str]:
    excludes = [part for name in EXCLUDED for part in ("--exclude", name)]
    return [
        engine, "scan", "--json", "--dataflow-traces",
        "--enable-interfile",
        # Or an enclosing git repository becomes the project, and nothing is followed, silently.
        "--project-root", ".",
        "--interfile-depth", str(DEPTH),
        "--interfile-timeout", str(INTERFILE_TIMEOUT_S),
        "--max-memory", str(MAX_MEMORY_MB),
        "--timeout", str(FILE_TIMEOUT_S),
        "--timeout-threshold", "3",
        "--jobs", str(JOBS),
        "--disable-nosem",
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files",
        *excludes,
        "--config", str(rules),
        ".",
    ]  # fmt: skip
