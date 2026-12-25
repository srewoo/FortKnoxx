"""One scoring pass over one dataset, or the reason there is no result."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .engine_result import EngineResult, merge
from .ground_truth import DATASET_SPECS, GroundTruthCase, load_ground_truth
from .metrics import ScannerMetrics, canonical_cwe_family, compute_metrics, overall
from .scan import PRODUCT, ScanOutcome, scan
from .soundness import soundness, unchecked

DATASETS_ROOT = Path(__file__).resolve().parents[1] / "datasets"
_FETCH = "fetch it with benchmarks/datasets/fetch.sh"


class RunFailed(RuntimeError):
    def __init__(self, reason: str, engines: list[EngineResult] | None = None) -> None:
        super().__init__(reason)
        self.engines = engines or []


@dataclass
class Dataset:
    name: str
    root: Path
    scan_root: Path
    targets: list[Path]
    truth: list[dict]


@dataclass
class Measurement:
    engines: list[EngineResult]
    predictions: list[dict]
    metrics: list[ScannerMetrics]
    overall: list[ScannerMetrics]
    unlabelled: dict[str, int]
    soundness: dict


def split_by_case(preds: list[dict], scan_root: Path, dataset: str, known: set[str]) -> tuple[list[dict], list[dict]]:
    """``(predictions with their case id, predictions on nothing labelled)``."""
    spec = DATASET_SPECS[dataset]
    labelled, unlabelled = [], []
    for p in preds:
        case_id = ""
        if p.get("file"):
            path = Path(p["file"])
            if not path.is_absolute():
                path = (scan_root / path) if not path.exists() else path.resolve()
            if spec.case_id_for_line is not None:
                case_id = spec.case_id_for_line(path, p.get("line"))
            else:
                case_id = spec.case_id_for(path)
        if case_id in known:
            labelled.append({**p, "case_id": case_id})
        else:
            unlabelled.append(p)
    return labelled, unlabelled


def _gt_to_dict(c: GroundTruthCase) -> dict:
    return {"case_id": c.case_id, "cwe": c.cwe, "is_vulnerable": c.is_vulnerable, "dataset": c.dataset}


def load_dataset(name: str) -> Dataset:
    if name not in DATASET_SPECS:
        raise RunFailed(f"unknown dataset '{name}' (known: {', '.join(DATASET_SPECS)})")
    spec = DATASET_SPECS[name]
    root = spec.root or DATASETS_ROOT / name
    cases = load_ground_truth(name, root)
    if not cases:
        raise RunFailed(f"dataset {name} has no labelled cases at {root}; {_FETCH}")
    scan_root = root / spec.scan_subdir
    targets = [scan_root / sub for sub in spec.scan_only] or [scan_root]
    absent = [str(t) for t in targets if not t.is_dir()]
    if absent:
        raise RunFailed(f"dataset {name} is incomplete, {absent[0]} is missing; {_FETCH}")
    return Dataset(name, root, scan_root, targets, [_gt_to_dict(c) for c in cases])


def _check(engines: list[EngineResult]) -> None:
    broken = [f"{e.name} failed: {e.reason}" for e in engines if e.status == "failed"]
    if broken:
        raise RunFailed("; ".join(broken), engines)
    if all(e.status == "not_run" for e in engines):
        why = "; ".join(f"{e.name}: {e.reason}" for e in engines)
        raise RunFailed(f"nothing was measured ({why})", engines)


def _unlabelled_counts(preds: list[dict]) -> dict[str, int]:
    seen: dict[str, set] = {}
    for p in preds:
        seen.setdefault(p["scanner"], set()).add((p.get("file"), canonical_cwe_family(p.get("cwe"))))
    return {scanner: len(found) for scanner, found in seen.items()}


def measure(dataset: Dataset, scanners: list[str]) -> Measurement:
    outcomes: list[ScanOutcome] = [scan(t, scanners) for t in dataset.targets]
    engines = merge(e for o in outcomes for e in o.engines)
    _check(engines)
    known = {c["case_id"] for c in dataset.truth}
    found = [p for e in engines for p in e.predictions]
    preds, rest = split_by_case(found, dataset.scan_root, dataset.name, known)
    measured = [e.name for e in engines if e.status != "not_run"]
    metrics = compute_metrics(preds, dataset.truth, scanners=measured)
    unlabelled = _unlabelled_counts(rest)
    if PRODUCT in measured:
        raw = [p for o in outcomes for p in o.raw]
        before, _ = split_by_case(raw, dataset.scan_root, dataset.name, known)
        checked = soundness(before, [p for p in preds if p["scanner"] == PRODUCT], dataset.truth)
    else:
        checked = unchecked(f"the {PRODUCT} pipeline was not run")
    return Measurement(engines, preds, metrics, overall(metrics, unlabelled), unlabelled, checked)
