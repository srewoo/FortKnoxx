"""Where a checkout came from, in memory only: ``env`` contains the access token."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True, repr=False)
class Remote:
    url: str
    ref: str
    env: dict[str, str]
    # False: a pull request scan, for which commits from before it don't matter.
    has_wanted_history: bool = True


_remotes: dict[str, Remote] = {}


def remember(path: str, remote: Remote) -> None:
    _remotes[os.path.realpath(path)] = remote


def find(path: str) -> Remote | None:
    return _remotes.get(os.path.realpath(path))


def forget(path: str) -> None:
    _remotes.pop(os.path.realpath(path), None)
