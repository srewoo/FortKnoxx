"""Run a wrapper against a real tool and collect what it said about its own coverage."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path
from typing import Any

import pytest

from scanners.problems import start_collecting, start_notes


def needs(tool: str):
    return pytest.mark.skipif(shutil.which(tool) is None, reason=f"{tool} is not installed")


def write(root: Path, files: dict[str, str]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return root


def run(coro_func, *args: Any, **kwargs: Any) -> tuple[Any, list[str], list[str]]:
    """``(result, problems, notes)`` of one async scan."""

    async def go():
        problems, notes = start_collecting(), start_notes()
        return await coro_func(*args, **kwargs), problems, notes

    return asyncio.run(go())


def hidden(findings: list[dict]) -> dict[int, str]:
    """Line -> directive of every finding marked as hidden by a comment."""
    return {f["line_start"]: f["inline_suppression"] for f in findings if f.get("inline_suppressed")}
