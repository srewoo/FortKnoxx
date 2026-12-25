"""Comments that silence a scanner must not decide whether a fix worked."""

from __future__ import annotations

import re
from pathlib import Path

from services.pull_requests.mutes import _MUTE

_ALSO_MUTE = re.compile(r"bridgecrew:skip|cortex:skip", re.IGNORECASE)
# "/* eslint rule: off */" reconfigures rules without saying "disable", and may span lines.
_ESLINT_CONFIG = re.compile(r"/\*[\s\ufeff]*eslint(?=[\s\ufeff])")


def adds_mute(before: str, after: str) -> bool:
    """Whether the patch brings in a comment that switches a check off."""
    old = set(before.splitlines())
    added = (line for line in after.splitlines() if line not in old)
    if any(_MUTE.search(line) or _ALSO_MUTE.search(line) for line in added):
        return True
    return len(_ESLINT_CONFIG.findall(after)) > len(_ESLINT_CONFIG.findall(before))


def unmute(path: Path) -> None:
    """Switch off every muting comment in a throwaway copy; line numbers do not change."""
    text = path.read_bytes().decode("utf-8", "surrogateescape")
    for pattern in (_MUTE, _ALSO_MUTE):
        text = pattern.sub(lambda match: "_" + match[0][1:], text)
    text = _ESLINT_CONFIG.sub(lambda match: match[0][:-6] + "_slint", text)
    path.write_bytes(text.encode("utf-8", "surrogateescape"))
