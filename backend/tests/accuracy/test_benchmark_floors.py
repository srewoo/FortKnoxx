"""The checked-in floors and the script that holds a result file to them."""

from __future__ import annotations

import copy
import json
import re

import pytest
import yaml
from benchmarks.harness import floors

from .conftest import REPO_ROOT

FLOORS = yaml.safe_load((REPO_ROOT / "benchmarks" / "floors.yaml").read_text())
RESULT = {
    "dataset": "go_suite",
    "status": "completed",
    "overall": [
        {"scanner": name, "precision": 1.0, "recall": 1.0, "fp_rate": 0.0}
        for name in ("fortknoxx", "semgrep", "gosec")
    ],
    "soundness": {"checked": True, "violations": 0, "case_ids": []},
}


def check(change=None):
    result = copy.deepcopy(RESULT)
    if change:
        change(result)
    return floors.check(result, FLOORS)


def test_should_pass_a_result_above_every_floor():
    assert check() == []


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        (lambda r: r["overall"][0].update(recall=0.9), "recall"),
        (lambda r: r["overall"][0].update(precision=0.5), "precision"),
        (lambda r: r["overall"][0].update(fp_rate=0.5), "false-positive"),
        (lambda r: r["soundness"].update(violations=1, case_ids=["x"]), "soundness"),
        (lambda r: r["soundness"].update(checked=False), "soundness"),
        (lambda r: r["overall"].pop(0), "fortknoxx"),
        (lambda r: r.update(status="failed", reason="semgrep broke"), "semgrep broke"),
        (lambda r: r.update(dataset="unheard_of"), "no floors"),
        (lambda r: r.update(repeat={"per_run": [{"overall": [], "soundness": r["soundness"]}]}), "fortknoxx"),
    ],
)
def test_should_report_each_kind_of_breach(change, needle):
    assert needle in " ".join(check(change))


def test_should_exit_non_zero_on_a_breach_and_zero_otherwise(tmp_path, capsys):
    path = tmp_path / "go_suite.json"
    path.write_text(json.dumps(RESULT))
    assert floors.main([str(path)]) == 0
    path.write_text(json.dumps(RESULT | {"status": "failed", "reason": "boom"}))
    assert floors.main([str(path)]) == 1
    assert "boom" in capsys.readouterr().err


def test_should_exit_non_zero_without_a_result_file(tmp_path):
    with pytest.raises(SystemExit) as none:
        floors.main([])
    assert none.value.code != 0
    assert floors.main([str(tmp_path / "missing.json")]) == 1


def _published(dataset: str, scanner: str) -> tuple[float, float, float]:
    text = (REPO_ROOT / "docs" / "benchmarks" / "latest.md").read_text()
    _, found, rest = text.partition(f"# Benchmark — {dataset}\n")
    assert found, f"latest.md publishes no {dataset} section, but floors.yaml holds floors for it"
    row = re.search(rf"^\| {scanner} \| ALL \|(.*)\|$", rest.split("## Per CWE family")[0], re.M)
    assert row, f"latest.md publishes no {scanner} row for {dataset}, but floors.yaml holds a floor for it"
    cells = row.group(1).split("|")
    precision, recall, fp_rate = (float(cells[i]) for i in (4, 5, 7))
    return precision, recall, fp_rate


@pytest.mark.parametrize(("dataset", "scanner"), [(d, s) for d, rows in FLOORS.items() for s in rows])
def test_should_set_each_floor_a_small_margin_below_the_published_figure(dataset, scanner):
    precision, recall, fp_rate = _published(dataset, scanner)
    floor = FLOORS[dataset][scanner]
    assert recall - 0.05 <= floor["min_recall"] <= recall
    assert precision - 0.05 <= floor["min_precision"] <= precision
    assert fp_rate <= floor["max_fp_rate"] <= fp_rate + 0.05


def test_should_cover_every_published_dataset_and_forbid_soundness_violations():
    assert set(FLOORS) == {"owasp_benchmark", "juliet_java", "security_eval", "go_suite"}
    assert all(rows["fortknoxx"]["max_soundness_violations"] == 0 for rows in FLOORS.values())
