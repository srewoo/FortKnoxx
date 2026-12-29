"""Shared by the cross-file tests: recorded engine reports and the real engine, when there is one.

The files in ``recorded/`` are Opengrep 2.2.0 output on small fixtures, with the
absolute paths rewritten. They are recordings, not inventions.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
APPS = HERE / "apps"
BACKEND = HERE.parents[1]


def recorded(name: str) -> str:
    return (HERE / "recorded" / f"{name}.json").read_text()


def engine() -> str | None:
    """The real binary: named by the environment, on PATH, or in the local tool folder."""
    named = os.environ.get("FORTKNOXX_OPENGREP_BIN") or "opengrep"
    local = BACKEND / ".tools" / "bin" / "opengrep"
    return shutil.which(named) or (str(local) if local.is_file() else None)


NO_ENGINE = (
    "Opengrep is not installed; set FORTKNOXX_OPENGREP_BIN (backend/docker/install-scanner-binaries.sh)"
)
