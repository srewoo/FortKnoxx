"""Benchmark runner.

Workflow:
  1. Load ground truth for each requested dataset.
  2. Scan the dataset's *test-code* subtree (see ``DATASET_SPECS``) with each
     requested scanner. Base engines run once; ``fortknoxx`` is their union.
  3. Map scanner paths -> case ids, keep only predictions on labelled cases.
  4. Compute the OWASP-style scorecard per scanner / CWE family.
  5. Write JSON + Markdown under ``benchmarks/results/<timestamp>/`` and
     refresh ``docs/benchmarks/latest.md``.

Shells out to scanner CLIs; never imports the FastAPI app, so CI needs no
MongoDB/Redis to produce numbers.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .ground_truth import DATASET_SPECS, GroundTruthCase, load_ground_truth
from .uniqueness import render_unique, unique_true_positives
from .metrics import compute_metrics, render_summary
from .scanners import SCANNERS, product_triage

logger = logging.getLogger("benchmark")

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASETS_ROOT = REPO_ROOT / "benchmarks" / "datasets"
RESULTS_ROOT = REPO_ROOT / "benchmarks" / "results"
BASE_ENGINES = ("semgrep", "bandit", "gosec")


@dataclass
class BenchmarkRun:
    dataset: str
    timestamp: str
    cases: int
    predictions: list[dict] = field(default_factory=list)
    metrics: list[dict] = field(default_factory=list)


def attach_case_ids(preds: list[dict], scan_root: Path, dataset: str, known: set[str]) -> list[dict]:
    """Resolve each prediction's file to a case id; drop unlabelled files."""
    spec = DATASET_SPECS[dataset]
    out = []
    for p in preds:
        if not p.get("file"):
            continue
        path = Path(p["file"])
        if not path.is_absolute():
            path = (scan_root / path) if not path.exists() else path.resolve()
        if spec.case_id_for_line is not None:
            case_id = spec.case_id_for_line(path, p.get("line"))
        else:
            case_id = spec.case_id_for(path)
        if case_id in known:
            out.append({**p, "case_id": case_id})
    return out


def scan(target: Path, scanners: list[str]) -> list[dict]:
    """Run each base engine at most once; derive ``fortknoxx`` from them."""
    needed = {s for s in scanners if s in BASE_ENGINES}
    if "fortknoxx" in scanners:
        needed |= set(BASE_ENGINES)
    base = {name: SCANNERS[name](target) for name in sorted(needed)}
    preds: list[dict] = []
    for name in scanners:
        if name == "fortknoxx":
            union = [{**r, "engine": engine, "scanner": "fortknoxx"} for engine, rows in base.items() for r in rows]
            preds += product_triage(union, target)
        elif name in base:
            preds += base[name]
        else:
            logger.warning("scanner %s not registered in harness — skipped", name)
    return preds


@dataclass
class BenchmarkRunner:
    datasets: list[str]
    scanners: list[str]
    output_dir: Path = RESULTS_ROOT
    write_latest: bool = True

    def run(self) -> list[BenchmarkRun]:
        timestamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
        run_dir = self.output_dir / timestamp
        run_dir.mkdir(parents=True, exist_ok=True)
        runs = [r for d in self.datasets if (r := self._run_one(d, timestamp, run_dir))]
        if runs and self.write_latest:
            latest = REPO_ROOT / "docs" / "benchmarks" / "latest.md"
            latest.parent.mkdir(parents=True, exist_ok=True)
            latest.write_text(_combine_summaries(runs, run_dir))
        return runs

    def _run_one(self, dataset: str, timestamp: str, run_dir: Path) -> BenchmarkRun | None:
        if dataset not in DATASET_SPECS:
            logger.warning("dataset %s has no scannable sources — skipped", dataset)
            return None
        ds_root = DATASET_SPECS[dataset].root or DATASETS_ROOT / dataset
        cases = load_ground_truth(dataset, ds_root)
        if not cases:
            logger.warning("dataset %s has no cases — skipped", dataset)
            return None
        spec = DATASET_SPECS[dataset]
        scan_root = ds_root / spec.scan_subdir
        known = {c.case_id for c in cases}
        targets = [scan_root / sub for sub in spec.scan_only] or [scan_root]
        raw = [p for t in targets for p in scan(t, self.scanners)]
        preds = attach_case_ids(raw, scan_root, dataset, known)
        metrics = compute_metrics(preds, [_gt_to_dict(c) for c in cases])
        run = BenchmarkRun(dataset, timestamp, len(cases), preds, [m.to_dict() for m in metrics])
        (run_dir / f"{dataset}.json").write_text(json.dumps(vars(run), indent=2))
        truth = [_gt_to_dict(c) for c in cases]
        unique = render_unique(unique_true_positives(preds, truth), dataset=dataset)
        (run_dir / f"{dataset}.md").write_text(render_summary(metrics, dataset=dataset) + "\n" + unique)
        logger.info("wrote results for %s → %s", dataset, run_dir)
        return run


def _gt_to_dict(c: GroundTruthCase) -> dict:
    return {"case_id": c.case_id, "cwe": c.cwe, "is_vulnerable": c.is_vulnerable, "dataset": c.dataset}


def _combine_summaries(runs: list[BenchmarkRun], run_dir: Path) -> str:
    parts = [
        "# FortKnoxx Benchmark Results",
        "",
        f"Run: `{runs[0].timestamp}` — generated by `make benchmark`; do not edit by hand.",
        "",
        "Scoring follows the OWASP Benchmark scorecard: a case counts only if the",
        "scanner reports *that case's* weakness (CWE family). Youden = TPR − FPR.",
        "`fortknoxx` = the production SAST stack: Semgrep (rule set from",
        "`backend/engines/sast_config.py`) + Bandit + Gosec + the Java dataflow",
        "detector, then the dataflow verifier (refuted findings suppressed).",
        "Juliet is scored per testcase; see benchmarks/harness/juliet.py.",
        "",
    ]
    for r in runs:
        parts += [(run_dir / f"{r.dataset}.md").read_text(), ""]
    return "\n".join(parts)


def _parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="benchmark", description=__doc__)
    p.add_argument("--datasets", default="owasp_benchmark,security_eval")
    p.add_argument("--scanners", default="fortknoxx,semgrep,bandit")
    p.add_argument("--no-latest", action="store_true", help="don't overwrite docs/benchmarks/latest.md")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    runner = BenchmarkRunner(
        datasets=[d.strip() for d in args.datasets.split(",") if d.strip()],
        scanners=[s.strip() for s in args.scanners.split(",") if s.strip()],
        write_latest=not args.no_latest,
    )
    runs = runner.run()
    print(f"\nCompleted {len(runs)} benchmark run(s).")
    return 0 if runs else 1


if __name__ == "__main__":
    raise SystemExit(main())
