"""A small scannable dataset and stub engines for the benchmark harness tests."""

from __future__ import annotations

import functools
import json
from pathlib import Path

from benchmarks.harness import runner as runner_mod
from benchmarks.harness.ground_truth import DATASET_SPECS, DatasetSpec

SQL_BAD = """import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/u")
def u():
    db = sqlite3.connect("x")
    return str(db.execute("SELECT * FROM u WHERE n = '" + request.args["n"] + "'").fetchall())
"""
CASES = {
    "sql_bad": ("CWE-89", True, SQL_BAD),
    "sql_good": ("CWE-89", False, "def one():\n    return 1\n"),
}


def make_dataset(tmp_path: Path, monkeypatch, cases: dict = CASES) -> Path:
    """Register a temporary dataset under the ``go_suite`` name (a ``labels.json`` dataset)."""
    root = tmp_path / "ds"
    root.mkdir()
    labels = []
    for case_id, (cwe, vulnerable, source) in cases.items():
        (root / f"{case_id}.py").write_text(source)
        labels.append({"case_id": case_id, "file": f"{case_id}.py", "cwe": cwe, "is_vulnerable": vulnerable})
    (root / "labels.json").write_text(json.dumps(labels))
    spec = DatasetSpec("go_suite", ".", lambda p: p.stem, root=root)
    monkeypatch.setitem(DATASET_SPECS, "go_suite", spec)
    return root


# The product asks Semgrep for a second report saying which findings comments hide.
_SARIF = """for a in "$@"; do case "$a" in --sarif-output=*) echo '{"runs": []}' > "${a#*=}";; esac; done"""


def stub(path: Path, body: str) -> str:
    path.write_text(f"#!/bin/sh\n{_SARIF}\n{body}\n")
    path.chmod(0o755)
    return str(path)


def run_cli(tmp_path: Path, monkeypatch, scanners: str, *extra: str) -> tuple[int, Path]:
    """``runner.main`` with results (and latest.md) kept under ``tmp_path``."""
    out = tmp_path / "results"
    monkeypatch.setattr(runner_mod, "REPO_ROOT", tmp_path / "repo")
    monkeypatch.setattr(runner_mod, "BenchmarkRunner", functools.partial(_REAL_RUNNER, output_dir=out))
    args = ["--datasets", "go_suite", "--scanners", scanners, *extra]
    return runner_mod.main(args), out


_REAL_RUNNER = runner_mod.BenchmarkRunner


def result_of(out: Path, dataset: str = "go_suite") -> dict:
    return json.loads(next(out.glob(f"*/{dataset}.json")).read_text())


def table_of(out: Path, dataset: str = "go_suite") -> str:
    return next(out.glob(f"*/{dataset}.md")).read_text()
