"""How many things an ignore or tool settings file takes out of a scan."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import yaml

_MAX_BYTES = 1_000_000
# Parsers go quadratic on some inputs, in a thread no scanner timeout can stop.
_MAX_PARSED_BYTES = 64_000


class _Aliased(Exception):
    """The YAML repeats parts of itself; expanding them can take for ever."""


class _NoAliases(yaml.SafeLoader):
    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise _Aliased
        return super().compose_node(parent, index)


def _yaml(text: str) -> Any:
    return yaml.load(text, Loader=_NoAliases)  # noqa: S506 - a SafeLoader


_PARSERS = {".yaml": _yaml, ".yml": _yaml, ".toml": tomllib.loads, ".json": json.loads}


def _listed(document: Any) -> int:
    """The items of every list in a settings document. Without recursion: the file sets the depth."""
    total, waiting = 0, [document]
    while waiting:
        value = waiting.pop()
        if isinstance(value, dict):
            waiting.extend(value.values())
        elif isinstance(value, list):
            total += len(value)
    return total


def _lines(text: str) -> list[str]:
    stripped = (line.strip() for line in text.splitlines())
    return [line for line in stripped if line and not line.startswith(("#", "["))]


def _assigned(lines: list[str]) -> int:
    """``skips = B602,B607`` and ``disable=SC2086`` are two entries and one."""
    return sum(len([v for v in line.partition("=")[2].split(",") if v.strip()]) or 1 for line in lines)


def count_entries(path: Path) -> int | None:
    """None if not counted: a link or an oversized file is not read, YAML aliases are not expanded."""
    parser = _PARSERS.get(path.suffix)
    limit = _MAX_PARSED_BYTES if parser else _MAX_BYTES
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    if parser:
        try:
            return _listed(parser(text))
        except _Aliased:
            return None
        except Exception:  # noqa: BLE001 - YAML tags raise KeyError and worse; the scan must go on
            return len(_lines(text))  # unreadable to us too: its lines are the best count
    lines = _lines(text)
    return _assigned(lines) if path.name.endswith(("shellcheckrc", ".bandit", ".sqlfluff")) else len(lines)
