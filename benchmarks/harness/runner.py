"""Benchmark runner.

Workflow:
  1. Load ground truth for each requested dataset.
  2. Scan the dataset's *test-code* subtree (see ``DATASET_SPECS``) with each
     requested scanner. Base engines run once; ``fortknoxx`` is their union.
  3. Map scanner paths -> case ids.
  4. Compute the OWASP-style scorecard per scanner / CWE family, and check that
     no real vulnerability a raw scanner reported was removed.
  5. Write JSON + Markdown under ``benchmarks/results/<timestamp>/`` and
     replace the measured datasets' sections in ``docs/benchmarks/latest.md``.

The harness fails closed: if any requested engine or dataset could not be
measured, that dataset's files say FAILED and carry no table, ``latest.md`` is
left alone and the exit code is 1.

Shells out to scanner CLIs; never imports the FastAPI app, so CI needs no
MongoDB to produce numbers.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path

from .measure import Dataset, Measurement, RunFailed, load_dataset, measure
from .provenance import dataset_revision, rule_versions, source_state, tool_versions
from .repeat import combined_soundness, summarise
from .report import failed_report, published, success_report

logger = logging.getLogger("benchmark")

REPO_ROOT = Path(__file__).resolve().parents[2]
RESULTS_ROOT = REPO_ROOT / "benchmarks" / "results"


@dataclass
class BenchmarkRun:
    dataset: str
    timestamp: str
    status: str = "completed"
    reason: str = ""
    cases: int = 0
    engines: list[dict] = field(default_factory=list)
    predictions: list[dict] = field(default_factory=list)
    metrics: list[dict] = field(default_factory=list)
    overall: list[dict] = field(default_factory=list)
    soundness: dict = field(default_factory=dict)
    provenance: dict = field(default_factory=dict)
    repeat: dict | None = None


@dataclass
class BenchmarkRunner:
    datasets: list[str]
    scanners: list[str]
    output_dir: Path = RESULTS_ROOT
    write_latest: bool = True
    repeat: int = 1
    publish_date: str | None = None

    def run(self) -> list[BenchmarkRun]:
        timestamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%S%fZ")
        run_dir = self.output_dir / timestamp
        run_dir.mkdir(parents=True, exist_ok=True)
        # Read once: history files written for one dataset must not make the next look modified.
        source = source_state(REPO_ROOT)
        runs = [self._run_one(d, timestamp, run_dir, source) for d in self.datasets]
        if runs and self.write_latest and all(r.status == "completed" for r in runs):
            latest = REPO_ROOT / "docs" / "benchmarks" / "latest.md"
            latest.parent.mkdir(parents=True, exist_ok=True)
            sections = [(run_dir / f"{r.dataset}.md").read_text() for r in runs]
            existing = latest.read_text() if latest.is_file() else ""
            latest.write_text(published(existing, sections, timestamp))
        return runs

    def _run_one(self, name: str, timestamp: str, run_dir: Path, source: dict) -> BenchmarkRun:
        try:
            dataset = load_dataset(name)
            measurements = [measure(dataset, self.scanners) for _ in range(self.repeat)]
            run, markdown = self._completed(dataset, measurements, timestamp, source)
        except RunFailed as exc:
            run = BenchmarkRun(name, timestamp, "failed", str(exc), engines=[e.record() for e in exc.engines])
            markdown = failed_report(name, str(exc), exc.engines)
        except Exception as exc:  # any crash is a failed run that must be on record
            logger.exception("benchmark of %s crashed", name)
            run = BenchmarkRun(name, timestamp, "failed", f"the harness crashed: {exc!r}")
            markdown = failed_report(name, run.reason, [])
        (run_dir / f"{name}.json").write_text(json.dumps(vars(run), indent=2))
        (run_dir / f"{name}.md").write_text(markdown)
        if run.status == "completed" and self.publish_date:
            _write_history(run, self.publish_date)
        logger.info("wrote results for %s → %s", name, run_dir)
        return run

    def _completed(
        self, dataset: Dataset, measurements: list[Measurement], timestamp: str, source: dict
    ) -> tuple[BenchmarkRun, str]:
        last = replace(measurements[-1], soundness=combined_soundness(measurements))
        repeat = summarise(measurements) if len(measurements) > 1 else None
        engines = {e.name for e in last.engines if e.status != "not_run"}
        if "fortknoxx" in engines:
            engines |= {"semgrep", "bandit", "gosec"}
        provenance = {
            "tools": tool_versions(engines),
            "rules": rule_versions() if "semgrep" in engines else {},
            "dataset": dataset_revision(dataset.root, dataset.targets),
            "source": source,
        }
        run = BenchmarkRun(
            dataset.name, timestamp, cases=len(dataset.truth),
            engines=[e.record() for e in last.engines], predictions=last.predictions,
            metrics=[m.to_dict() for m in last.metrics], overall=[m.to_dict() for m in last.overall],
            soundness=last.soundness, provenance=provenance, repeat=repeat,
        )  # fmt: skip
        return run, success_report(dataset.name, last, dataset.truth, repeat)


def _write_history(run: BenchmarkRun, date: str) -> None:
    """The small, committable record a published number can be traced to."""
    keep = ("dataset", "timestamp", "cases", "engines", "overall", "soundness", "provenance")
    summary = {"date": date, **{key: getattr(run, key) for key in keep}}
    if run.repeat:
        summary["spread"] = {"runs": run.repeat["runs"], **run.repeat["spread"]}
    history = REPO_ROOT / "docs" / "benchmarks" / "history"
    history.mkdir(parents=True, exist_ok=True)
    (history / f"{date}-{run.dataset}.json").write_text(json.dumps(summary, indent=2) + "\n")


def _count(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _date(value: str) -> str:
    return dt.date.fromisoformat(value).isoformat()


def _names(value: str) -> list[str]:
    return list(dict.fromkeys(name.strip() for name in value.split(",") if name.strip()))


def _parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="benchmark", description=__doc__)
    p.add_argument("--datasets", type=_names, default="owasp_benchmark,security_eval")
    p.add_argument("--scanners", type=_names, default="fortknoxx,semgrep,bandit")
    p.add_argument("--no-latest", action="store_true", help="don't overwrite docs/benchmarks/latest.md")
    p.add_argument("--output-dir", type=Path, help="where result files go (default: benchmarks/results)")
    p.add_argument("--repeat", type=_count, default=1, help="run each dataset N times and report the spread")
    p.add_argument("--publish-date", type=_date, help="YYYY-MM-DD: also leave a summary in docs/benchmarks/history")
    args = p.parse_args(argv)
    if not args.datasets or not args.scanners:
        p.error("name at least one dataset and one scanner")
    return args


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    options = {"output_dir": args.output_dir} if args.output_dir else {}
    runner = BenchmarkRunner(
        datasets=args.datasets,
        scanners=args.scanners,
        write_latest=not args.no_latest,
        repeat=args.repeat,
        publish_date=args.publish_date,
        **options,
    )
    runs = runner.run()
    for run in runs:
        _announce(run)
    failures = sum(run.status != "completed" for run in runs)
    print(f"\nCompleted {len(runs) - failures} benchmark run(s), {failures} failed.")
    return 1 if failures or not runs else 0


def _announce(run: BenchmarkRun) -> None:
    if run.status != "completed":
        print(f"FAILED {run.dataset}: {run.reason}", file=sys.stderr)
    elif run.soundness.get("checked"):
        found = run.soundness
        cases = f": {', '.join(found['case_ids'])}" if found["case_ids"] else ""
        print(f"{run.dataset}: {found['violations']} soundness violation(s){cases}")
    else:
        print(f"{run.dataset}: soundness not checked, {run.soundness.get('reason')}")


if __name__ == "__main__":
    raise SystemExit(main())
