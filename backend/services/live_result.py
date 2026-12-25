"""The parts of a live or agent run that the coverage response serves beside the ledger.

An allowlist: the scan document also holds facts, requests and spend that are
not for every reader of a scan. ``None`` means "not recorded" (an old scan, or
a part that did not apply), which a reader must not mistake for "nothing".
Text here can quote the target, so readers treat it as untrusted.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from engines.api_testing.ingest.model import mask_url

_MAX_ITEMS = 200
_MAX_TEXT = 500
_MAX_NARRATIVE = 2000
_NUMBERS = ("tests_run", "tests_skipped", "confirmed", "needs_review", "canary_cleanup_failed")
# list -> the keys kept of each entry
_LISTS: dict[str, tuple[str, ...]] = {
    "inconclusive": ("test_id", "target", "reason"),
    "not_run": ("test_id", "target", "reason"),
    "tests_errored": ("test_id", "target", "reason"),
    "identities": ("name", "login_state", "reason"),
    "skipped_tests": ("test", "reason"),
    "left_out": ("what", "count"),
    "sampled": ("what", "count"),
    "test_data_left_at": ("method", "url", "object_id", "reason"),
}
_ADDRESSES = ("canary_survivors", "canary_unchecked")


def _text(value: Any, limit: int = _MAX_TEXT) -> str | None:
    return None if value is None else str(value)[:limit]


def _address(value: Any) -> str:
    try:
        # For reading only: the encoded mask ("%3Cmasked%3E") is spelt out.
        return mask_url(str(value)).replace("%3Cmasked%3E", "<masked>")[:_MAX_TEXT]
    except ValueError:
        return "(address not shown)"


def _cell(key: str, value: Any) -> Any:
    if key == "count":
        return value if isinstance(value, int) else None
    if key in ("url", "target") and value is not None:
        return _address(value)
    return _text(value)


def _rows(entries: Any, keys: tuple[str, ...]) -> list[dict[str, Any]] | None:
    if not isinstance(entries, list):
        return None
    rows = [e if isinstance(e, Mapping) else {keys[-1]: e} for e in entries[:_MAX_ITEMS]]
    return [{key: _cell(key, row.get(key)) for key in keys} for row in rows]


def _access(summary: Any) -> dict[str, Any] | None:
    if not isinstance(summary, Mapping):
        return None
    out: dict[str, Any] = {key: _text(summary.get(key)) for key in ("status", "reason", "skipped")}
    out.update({key: summary[key] if isinstance(summary.get(key), int) else None for key in _NUMBERS})
    out.update({name: _rows(summary.get(name), keys) for name, keys in _LISTS.items()})
    for name in _ADDRESSES:
        found = summary.get(name)
        out[name] = [_address(a) for a in found[:_MAX_ITEMS]] if isinstance(found, list) else None
    # A list cut to fit says how long it was.
    out["totals"] = {
        name: len(summary[name])
        for name in (*_LISTS, *_ADDRESSES)
        if isinstance(summary.get(name), list) and len(summary[name]) > _MAX_ITEMS
    }
    return out


def _agent(record: Any) -> dict[str, Any] | None:
    if not isinstance(record, Mapping):
        return None
    limits = record.get("limits_reached")
    return {
        "stop_reason": _text(record.get("stop_reason")),
        "narrative": _text(record.get("narrative"), _MAX_NARRATIVE),
        "narrative_caveat": _text(record.get("narrative_caveat")),
        "limits_reached": [str(x)[:_MAX_TEXT] for x in limits[:20]] if isinstance(limits, list) else None,
        "finished_by_agent": record.get("finished_by_agent")
        if isinstance(record.get("finished_by_agent"), bool)
        else None,
    }


def run_fields(scan: Mapping[str, Any]) -> dict[str, Any]:
    """``warnings``, ``access`` and ``agent`` for the coverage response of ``scan``."""
    warnings = scan.get("warnings")
    return {
        "warnings": [str(w)[:_MAX_TEXT] for w in warnings[:_MAX_ITEMS]]
        if isinstance(warnings, list)
        else None,
        "access": _access(scan.get("access_suite")),
        "agent": _agent(scan.get("pentest")),
    }
