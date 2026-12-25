"""The names one finding goes by. Two findings are the same if any name matches.

A stored fingerprint moves when the lines around a finding change, so code also
carries its own line ("look"). Live findings have no code, so they are named by
what was tested. A renamed file or an edited flagged line is a new finding.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from engines.triage.advisories import advisory_ids, is_dependency, package_of, primary_id
from engines.triage.fingerprint import _normalise_path
from engines.triage.placeholder_secrets import is_secret_finding
from services.pull_requests.select import look

LIVE_KINDS = frozenset({"live", "agent"})
_NOT_CODE = "requires login"  # Semgrep's registry puts this where the source line belongs


def _hashed(prefix: str, *parts: Any) -> str:
    raw = "\x00".join(str(part or "") for part in parts)
    return f"{prefix}:{hashlib.sha256(raw.encode('utf-8', 'replace')).hexdigest()[:32]}"


def place_of(finding: Mapping[str, Any]) -> str:
    return _hashed("at", finding.get("file_path"))


def _is_live(finding: Mapping[str, Any], scan_kind: str) -> bool:
    address = str(finding.get("url") or finding.get("file_path") or "")
    return scan_kind in LIVE_KINDS or address.lower().startswith(("http://", "https://"))


def _live_key(finding: Mapping[str, Any]) -> str:
    # The title is needed: every missing-header finding shares its address and category.
    rule = finding.get("rule_id") or finding.get("category")
    path = _normalise_path(str(finding.get("url") or finding.get("file_path") or ""))
    method = str(finding.get("method") or "").upper()
    return _hashed(
        "live", rule, finding.get("cwe"), finding.get("title"), method, path, finding.get("parameter")
    )


def keys_of(finding: Mapping[str, Any], scan_kind: str) -> tuple[str, ...]:
    """At least one key, the most specific first."""
    found = dict(finding)
    if is_dependency(found):
        package, advisory = package_of(found)[0], primary_id(advisory_ids(found))
        if package and advisory:
            return (_hashed("dep", package, advisory, found.get("file_path")),)
    if _is_live(found, scan_kind):
        return (_live_key(found),)
    keys = [f"fp:{found['fingerprint']}"] if found.get("fingerprint") else []
    if is_secret_finding(found):  # redacted snippets of two secrets can be identical
        keys.append(_hashed("sec", found.get("rule_id"), found.get("file_path"), found.get("line_start")))
    elif str(found.get("code_snippet") or "").strip() != _NOT_CODE and (seen := look(found)):
        keys.append(_hashed("look", *seen))
    return tuple(keys) or (
        _hashed("weak", found.get("detected_by"), found.get("file_path"), found.get("title")),
    )
