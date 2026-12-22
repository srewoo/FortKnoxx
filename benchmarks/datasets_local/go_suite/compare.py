"""Raw vs dataflow-verified go_suite scorecard per tool. Run from the repo root.

``python benchmarks/datasets_local/go_suite/compare.py``; exits 1 if the
verifier suppressed any true positive.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from benchmarks.harness import ground_truth, runner, scanners  # noqa: E402
from benchmarks.harness.metrics import compute_metrics  # noqa: E402
from engines.triage.dataflow_gate import apply_dataflow_verification  # noqa: E402

ROOT = ground_truth.DATASET_SPECS["go_suite"].root
CASES = ground_truth.load_ground_truth("go_suite", ROOT)
TRUTH = [runner._gt_to_dict(c) for c in CASES]
KNOWN = {c.case_id for c in CASES}


def score(rows: list[dict]) -> tuple[dict[str, int], set[str]]:
    preds = runner.attach_case_ids(rows, ROOT, "go_suite", KNOWN)
    metrics = compute_metrics(preds, TRUTH)
    totals = {k: sum(getattr(m, k) for m in metrics) for k in ("tp", "fp", "fn", "tn")}
    vulnerable = {c["case_id"]: c for c in TRUTH if c["is_vulnerable"]}
    hit = {
        p["case_id"]
        for p in preds
        if p["case_id"] in vulnerable
        and compute_metrics([p], [vulnerable[p["case_id"]]])[0].tp
    }
    return totals, hit


def verified(rows: list[dict]) -> list[dict]:
    findings = [
        {
            **p,
            "file_path": p["file"],
            "line_start": p["line"],
            "line_end": p.get("end_line"),
        }
        for p in rows
    ]
    return apply_dataflow_verification(findings, str(ROOT))[0]


def main() -> int:
    base = {
        name: scanners.SCANNERS[name](ROOT) for name in ("bandit", "gosec", "semgrep")
    }
    union = [{**p, "scanner": "fortknoxx"} for rows in base.values() for p in rows]
    lost = 0
    for tool, rows in (
        ("gosec", base["gosec"]),
        ("semgrep", base["semgrep"]),
        ("fortknoxx", union),
    ):
        before, hit_before = score(rows)
        after, hit_after = score(verified(rows))
        print(f"{tool:10} raw      {before}")
        print(f"{tool:10} verified {after}")
        print(f"{tool:10} true positives suppressed: {sorted(hit_before - hit_after)}")
        lost += len(hit_before - hit_after)
    return 1 if lost else 0


if __name__ == "__main__":
    raise SystemExit(main())
