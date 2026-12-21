"""Score a live-scan run against the DAST ground truth (task 3.7).

Input: ``ground_truth.yaml`` and a scan's findings JSON (the ``findings``
array a DAST scan returns). Output: per-app Tier A / Tier B recall and
main-list precision, counting only ``confirmed`` findings on the main list.

Usage:
    python -m benchmarks.dast.score --app juice_shop --findings run.json

This does not run the scan — see README.md for the live procedure. It exists
so the numbers are computed the same way every time, not eyeballed.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).resolve().parent


def load_truth(app: str) -> dict[str, Any]:
    doc = yaml.safe_load((HERE / "ground_truth.yaml").read_text())
    if app not in doc:
        raise SystemExit(f"unknown app '{app}'; known: {', '.join(doc)}")
    return doc[app]


def _on_main_list(f: dict[str, Any]) -> bool:
    return f.get("triage_tier") != "needs_review" and (
        f.get("proof_outcome") in (None, "confirmed") and f.get("runtime_verified") is not False)


def confirmed_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [f for f in findings if _on_main_list(f) and f.get("test_id")]


def _norm_route(text: str) -> str:
    """Compare routes ignoring parameter names: 'GET /x/{id}' ~ 'GET /x/{userId}'."""
    import re
    return re.sub(r"\{[^}]+\}", "{}", str(text or "").strip())


def _case_hit(case: dict[str, Any], confirmed: list[dict[str, Any]]) -> bool:
    """A case is hit only by a confirmed finding of a mapped test id ON THAT route.

    Without the route check, one generic FK-BL005 would credit every BL005
    case — exactly the recall inflation the plan warns about.
    """
    wanted, route = set(case.get("maps_to", [])), case.get("route")
    for f in confirmed:
        if f.get("test_id") not in wanted:
            continue
        if route is None:
            return True
        finding_route = f"{f.get('method', '')} {f.get('file_path', '')}".strip()
        if _norm_route(finding_route).endswith(_norm_route(route)) or \
                _norm_route(f.get("file_path", "")) == _norm_route(route.split(" ", 1)[-1]):
            return True
    return False


def _tier_recall(cases: list[dict[str, Any]], confirmed: list[dict[str, Any]]) -> tuple[int, int]:
    return sum(1 for c in cases if _case_hit(c, confirmed)), len(cases)


def score(app: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    truth = load_truth(app)
    confirmed = confirmed_findings(findings)
    a_hit, a_total = _tier_recall(truth.get("tier_a", []), confirmed)
    b_hit, b_total = _tier_recall(truth.get("tier_b", []), confirmed)
    expected = {m for c in truth.get("tier_a", []) + truth.get("tier_b", []) for m in c.get("maps_to", [])}
    true_positives = sum(1 for f in confirmed if f.get("test_id") in expected)
    precision = round(true_positives / len(confirmed), 3) if confirmed else None
    found = {f.get("test_id") for f in confirmed}
    return {
        "app": app,
        "tier_a_recall": f"{a_hit}/{a_total}",
        "tier_b_recall": f"{b_hit}/{b_total}",
        "main_list_precision": precision,
        "confirmed_findings": len(confirmed),
        "unmatched_expected": sorted(expected - found),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--findings", required=True, help="scan findings JSON (array, or {findings:[...]})")
    args = ap.parse_args()
    data = json.loads(Path(args.findings).read_text())
    findings = data.get("findings", data) if isinstance(data, dict) else data
    print(json.dumps(score(args.app, findings), indent=2))


if __name__ == "__main__":
    main()
