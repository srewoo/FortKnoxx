"""Unique true positives: what each scanner finds that no other scanner does.

A scanner whose every true positive is also found by another scanner adds
noise and runtime but no detection; this is the number that justifies (or
doesn't) keeping a wrapper on by default.

Usage on recorded results (no re-scan needed):
    python -m benchmarks.harness.uniqueness benchmarks/results/<run>/<dataset>.json
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

from .metrics import canonical_cwe_family

# The product view ("fortknoxx": union of engines after dataflow triage) tags
# each finding with the engine that produced it; uniqueness is per engine.
PRODUCT = "fortknoxx"


def unique_true_positives(predictions: list[dict], ground_truth: list[dict]) -> dict[str, dict[str, int]]:
    """Per engine in the product view: ``tp`` (vulnerable cases hit) and ``unique`` (hit by no other engine)."""
    vulnerable = {g["case_id"]: canonical_cwe_family(g.get("cwe")) for g in ground_truth if g["is_vulnerable"]}
    hits: dict[str, set[str]] = defaultdict(set)
    for p in predictions:
        if p["scanner"] != PRODUCT:
            continue
        family = vulnerable.get(p["case_id"])
        if family and canonical_cwe_family(p.get("cwe")) == family:
            hits[p.get("engine") or "unknown"].add(p["case_id"])
    out = {}
    for scanner, cases in hits.items():
        others = set().union(*(c for s, c in hits.items() if s != scanner))
        out[scanner] = {"tp": len(cases), "unique": len(cases - others)}
    return dict(sorted(out.items()))


def render_unique(counts: dict[str, dict[str, int]], *, dataset: str) -> str:
    lines = [
        f"## Unique true positives — {dataset}",
        "",
        "| Engine | TP | Found by no other engine |",
        "| --- | ---: | ---: |",
    ]
    lines += [f"| {s} | {c['tp']} | {c['unique']} |" for s, c in counts.items()]
    return "\n".join(lines) + "\n"


def _truth(run: dict) -> list[dict]:
    from .ground_truth import load_ground_truth
    from .measure import DATASETS_ROOT

    cases = load_ground_truth(run["dataset"], DATASETS_ROOT / run["dataset"])
    return [{"case_id": c.case_id, "cwe": c.cwe, "is_vulnerable": c.is_vulnerable} for c in cases]


def main(argv: list[str]) -> int:
    for path in argv:
        run = json.loads(Path(path).read_text())
        truth = _truth(run)
        if not truth:
            print(f"{path}: dataset {run['dataset']} not fetched (benchmarks/datasets/fetch.sh)", file=sys.stderr)
            continue
        print(render_unique(unique_true_positives(run["predictions"], truth), dataset=run["dataset"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
