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
    if key in ("count", "line", "tests"):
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
    out["request_building"] = _request_building(summary.get("request_building"))
    out["expected_access"] = _expected(summary.get("expected_access"))
    # A list cut to fit says how long it was.
    out["totals"] = {
        name: len(summary[name])
        for name in (*_LISTS, *_ADDRESSES)
        if isinstance(summary.get(name), list) and len(summary[name]) > _MAX_ITEMS
    }
    return out


_BUILT_NUMBERS = ("operations_seen", "operations_built", "not_built_total")


def _request_building(block: Any) -> dict[str, Any] | None:
    """ADR-023: whether requests were built for this scan, and which write operations were not."""
    if not isinstance(block, Mapping):
        return None
    out: dict[str, Any] = {key: _text(block.get(key)) for key in ("status", "reason")}
    out.update({key: block[key] if isinstance(block.get(key), int) else None for key in _BUILT_NUMBERS})
    out["not_built"] = _rows(block.get("not_built"), ("method", "template", "reason"))
    left = block.get("possibly_left")
    out["possibly_left"] = [_address(a) for a in left[:_MAX_ITEMS]] if isinstance(left, list) else None
    return out


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _expected(block: Any) -> dict[str, Any] | None:
    """ADR-024: whether verdicts used a declaration or were inferred, and the unguarded-route leads."""
    if not isinstance(block, Mapping):
        return None
    out: dict[str, Any] = {key: _text(block.get(key)) for key in ("basis", "feature", "tenant_isolation")}
    out.update({key: _int(block.get(key)) for key in ("policy_number", "suppressed")})
    stored = block.get("declaration_stored")
    out["declaration_stored"] = stored if isinstance(stored, bool) else None
    counts, unmatched, leads = (
        block.get("counts"),
        block.get("rules_matching_no_route"),
        block.get("route_leads"),
    )
    out["counts"] = (
        {str(k)[:40]: v for k, v in counts.items() if _int(v) is not None}
        if isinstance(counts, Mapping)
        else None
    )
    out["rules_matching_no_route"] = (
        [str(r)[:_MAX_TEXT] for r in unmatched[:_MAX_ITEMS]] if isinstance(unmatched, list) else None
    )
    out["route_leads"] = None
    if isinstance(leads, Mapping):
        by = leads.get("by_outcome")
        out["route_leads"] = {
            "total": _int(leads.get("total")),
            "added_back": _int(leads.get("added_back")),
            "by_outcome": {str(k)[:40]: v for k, v in by.items() if _int(v) is not None}
            if isinstance(by, Mapping)
            else None,
            "items": _rows(leads.get("items"), ("method", "template", "file", "line", "outcome", "tests")),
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


_CLASS_NUMBERS = ("inputs", "tests", "confirmed", "likely", "refused", "undecided", "not_started")


def _injection(summary: Any) -> dict[str, Any] | None:
    """ADR-026: what the injection proofs did, class by class. No request or response text."""
    if not isinstance(summary, Mapping):
        return None
    classes = summary.get("classes")
    numbers = ("requests_sent", "request_allowance")
    return {
        "status": _text(summary.get("status")),
        "reason": _text(summary.get("reason")),
        "classes": {
            str(name)[:40]: {"status": _text(c.get("status")), "reason": _text(c.get("reason")),
                             **{k: c.get(k) if isinstance(c.get(k), int) else None for k in _CLASS_NUMBERS}}
            for name, c in list(classes.items())[:20] if isinstance(c, Mapping)
        } if isinstance(classes, Mapping) else None,
        **{k: summary.get(k) if isinstance(summary.get(k), int) else None for k in numbers},
        "allowance_used_up": summary.get("allowance_used_up") if "allowance_used_up" in summary else None,
        "bodies_sent": summary.get("bodies_sent") if "bodies_sent" in summary else None,
        "callbacks": _text(summary.get("callbacks")),
        "undecided": _rows(summary.get("undecided"), ("class", "test_id", "target", "parameter", "reason")),
    }  # fmt: skip


def run_fields(scan: Mapping[str, Any]) -> dict[str, Any]:
    """``warnings``, ``access``, ``injection`` and ``agent`` for the coverage response of ``scan``."""
    warnings = scan.get("warnings")
    return {
        "warnings": [str(w)[:_MAX_TEXT] for w in warnings[:_MAX_ITEMS]]
        if isinstance(warnings, list)
        else None,
        "access": _access(scan.get("access_suite")),
        "injection": _injection(scan.get("injection_proofs")),
        "agent": _agent(scan.get("pentest")),
    }
