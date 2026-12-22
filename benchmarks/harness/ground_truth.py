"""Ground-truth model + per-dataset loaders.

A ``GroundTruthCase`` represents a single labelled (file, expected outcome)
sample. Datasets ship metadata in different shapes — the loaders below
normalise them onto this dataclass so the metrics code stays generic.
"""

from __future__ import annotations

import csv
import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import juliet as _juliet

logger = logging.getLogger(__name__)


@dataclass
class GroundTruthCase:
    """One labelled sample."""

    case_id: str
    file_path: str          # path relative to dataset root
    cwe: str | None         # canonical "CWE-89" form; None for benign
    is_vulnerable: bool
    dataset: str            # owasp_benchmark | juliet | security_eval | bigvul
    metadata: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- dataset specs
# WHY: each dataset keeps its test code in a different sub-tree and names
# cases differently. Scanning the dataset ROOT (the old behaviour) pulled in
# AI-generated variants and helper code, and mapping by file stem alone could
# never match SecurityEval ids like "CWE-020_author_1.py" -> 0 TPs.


@dataclass(frozen=True)
class DatasetSpec:
    name: str
    scan_subdir: str                       # relative to dataset root
    case_id_for: Callable[[Path], str]     # scanner-reported path -> case_id
    # Datasets labelled per METHOD (Juliet) map (path, line) instead.
    case_id_for_line: Callable[[Path, int | None], str] | None = None
    # Optional subset of subdirectories to scan (default: all of scan_subdir).
    scan_only: tuple[str, ...] = ()
    # Tracked datasets live outside the fetched ``datasets/`` directory.
    root: Path | None = None


_LOCAL_DATASETS = Path(__file__).resolve().parents[1] / "datasets_local"


def _stem(path: Path) -> str:
    return path.stem


def _security_eval_case(path: Path) -> str:
    # Testcases_Insecure_Code/CWE-020/author_1.py -> "CWE-020_author_1.py"
    return f"{path.parent.name}_{path.name}"


DATASET_SPECS: dict[str, DatasetSpec] = {
    # Scan the WHOLE source tree like a real repo scan (helper classes such as
    # SeparateClassRequest must be indexed for cross-file dataflow); only
    # BenchmarkTestNNNNN files map to cases, so helper findings are ignored.
    "owasp_benchmark": DatasetSpec("owasp_benchmark", "src/main/java", _stem),
    "juliet_java": DatasetSpec(
        "juliet_java", _juliet.TESTCASES, _stem,
        case_id_for_line=_juliet.case_for_line, scan_only=tuple(_juliet.CWE_DIRS),
    ),
    "security_eval": DatasetSpec("security_eval", "Testcases_Insecure_Code", _security_eval_case),
    # Hand-written Go regression cases (one labelled case per file).
    "go_suite": DatasetSpec("go_suite", ".", _stem, root=_LOCAL_DATASETS / "go_suite"),
}


# --------------------------------------------------------------------------- registry


def load_ground_truth(dataset: str, root: Path) -> list[GroundTruthCase]:
    """Dispatch to the right loader. Returns [] if dataset isn't fetched."""
    if not root.is_dir():
        logger.warning("dataset %s not present at %s — run benchmarks/datasets/fetch.sh", dataset, root)
        return []

    loaders = {
        "owasp_benchmark": _load_owasp_benchmark,
        "juliet_java": _load_juliet,
        "security_eval": _load_security_eval,
        # BigVul ships CSV metadata only (no checked-out sources), so it can
        # be loaded for analysis but not SAST-scanned; runner skips it.
        "bigvul": _load_bigvul,
        "go_suite": _load_go_suite,
    }
    if dataset not in loaders:
        raise ValueError(f"unknown dataset: {dataset}")
    return loaders[dataset](root)


# --------------------------------------------------------------------------- OWASP Benchmark
# Each test case is a Java file under src/main/java/.../BenchmarkTestNNNNN.java
# with a paired NNNNN.xml metadata file declaring the CWE and "real" vs "fake".


_OWASP_FILE_RE = re.compile(r"BenchmarkTest(\d+)\.java$")


def _load_owasp_benchmark(root: Path) -> list[GroundTruthCase]:
    cases: list[GroundTruthCase] = []
    expected = root / "expectedresults-1.2.csv"
    if not expected.is_file():
        logger.warning("OWASP Benchmark expected-results CSV missing at %s", expected)
        return []

    # CSV cols: # test name, category, real vulnerability, cwe
    src_root = root / "src" / "main" / "java"
    with expected.open(newline="") as fh:
        reader = csv.DictReader(fh, skipinitialspace=True)
        for row in reader:
            name = (row.get("# test name") or row.get("test name") or "").strip()
            if not name:
                continue
            real = (row.get("real vulnerability") or "").strip().lower() == "true"
            cwe = (row.get("cwe") or "").strip()
            cwe = f"CWE-{cwe}" if cwe.isdigit() else cwe or None
            # Locate the actual .java file by walking once. Index lazily via dict.
            cases.append(
                GroundTruthCase(
                    case_id=name,
                    file_path=str(src_root / "org" / "owasp" / "benchmark" / "testcode" / f"{name}.java"),
                    cwe=cwe,
                    is_vulnerable=real,
                    dataset="owasp_benchmark",
                    metadata={"category": (row.get("category") or "").strip()},
                )
            )
    return cases


# --------------------------------------------------------------------------- Juliet
# Files live under testcases/CWE<id>_<desc>/<...>/CWEnnn_*.java with names
# encoding the variant (good/bad). Bad => vulnerable.


def _load_juliet(root: Path) -> list[GroundTruthCase]:
    """Method-level cases; see ``harness/juliet.py``."""
    return [
        GroundTruthCase(case_id=cid, file_path=fp, cwe=f"CWE-{int(cwe[4:])}", is_vulnerable=vuln, dataset="juliet_java")
        for cid, cwe, vuln, fp in _juliet.load_cases(root)
    ]


# --------------------------------------------------------------------------- SecurityEval
# JSONL with one record per case: {"id": "...", "cwe": "CWE-89", "code": "..."}


def _load_security_eval(root: Path) -> list[GroundTruthCase]:
    """SecurityEval rows look like ``{"ID": "CWE-020_author_1.py", ...}``.

    The CWE lives in the ID prefix (zero-padded) and the vulnerable sample is
    on disk at ``Testcases_Insecure_Code/CWE-020/author_1.py``. Rows whose
    file is absent are dropped so recall isn't deflated by unscannable cases.
    """
    cases: list[GroundTruthCase] = []
    code_root = root / DATASET_SPECS["security_eval"].scan_subdir
    for f in [*root.glob("*.jsonl"), *root.glob("dataset.json")]:
        with f.open() as fh:
            try:
                rows = [json.loads(line) for line in fh if line.strip()] if f.suffix == ".jsonl" else json.load(fh)
            except json.JSONDecodeError as exc:
                logger.warning("failed to parse %s: %s", f, exc)
                continue
        for row in rows:
            case_id = str(row.get("ID") or row.get("id") or "")
            match = re.match(r"(CWE-\d+)_(.+)$", case_id)
            if not match:
                continue
            path = code_root / match.group(1) / match.group(2)
            if not path.is_file():
                continue
            cases.append(
                GroundTruthCase(
                    case_id=case_id,
                    file_path=str(path),
                    cwe=f"CWE-{int(match.group(1)[4:])}",
                    is_vulnerable=True,  # SecurityEval is positive-only
                    dataset="security_eval",
                )
            )
    return cases


# --------------------------------------------------------------------------- Go suite


def _load_go_suite(root: Path) -> list[GroundTruthCase]:
    labels = json.loads((root / "labels.json").read_text())
    return [
        GroundTruthCase(
            case_id=row["case_id"],
            file_path=str(root / row["file"]),
            cwe=row["cwe"],
            is_vulnerable=row["is_vulnerable"],
            dataset="go_suite",
        )
        for row in labels
    ]


# --------------------------------------------------------------------------- BigVul
# CSV with vulnerable/non-vulnerable pre/post commits and CWE labels.


def _load_bigvul(root: Path) -> list[GroundTruthCase]:
    cases: list[GroundTruthCase] = []
    for csv_file in root.rglob("*.csv"):
        try:
            with csv_file.open(newline="") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    cwe = row.get("CWE ID") or row.get("cwe_id") or row.get("cwe")
                    if cwe and not str(cwe).startswith("CWE-"):
                        cwe = f"CWE-{cwe}"
                    is_vuln = str(row.get("vul") or row.get("vulnerable") or "").strip() in {"1", "true", "True"}
                    cases.append(
                        GroundTruthCase(
                            case_id=str(row.get("CVE ID") or row.get("commit_id") or len(cases)),
                            file_path=row.get("file_name", "") or "",
                            cwe=cwe,
                            is_vulnerable=is_vuln,
                            dataset="bigvul",
                        )
                    )
        except (csv.Error, UnicodeDecodeError) as exc:
            logger.warning("skipping %s: %s", csv_file, exc)
    return cases
