"""Did the FortKnoxx pipeline hide a real vulnerability a raw scanner had reported?"""

from __future__ import annotations

from collections import defaultdict

from .metrics import canonical_cwe_family


def _families(predictions: list[dict]) -> dict[str, set[str]]:
    found: dict[str, set[str]] = defaultdict(set)
    for p in predictions:
        found[p["case_id"]].add(canonical_cwe_family(p.get("cwe")))
    return found


def soundness(raw: list[dict], final: list[dict], truth: list[dict]) -> dict:
    """Vulnerable cases whose weakness was in ``raw`` and is gone from ``final``."""
    before, after = _families(raw), _families(final)
    gone = []
    for case in truth:
        family = canonical_cwe_family(case.get("cwe"))
        case_id = case["case_id"]
        if case["is_vulnerable"] and family in before.get(case_id, ()) and family not in after.get(case_id, ()):
            gone.append(case_id)
    return {"checked": True, "violations": len(gone), "case_ids": sorted(gone)}


def unchecked(reason: str) -> dict:
    return {"checked": False, "reason": reason}
