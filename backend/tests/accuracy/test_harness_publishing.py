"""What a published run writes: latest.md, history and the combined soundness figure."""

from __future__ import annotations

import json
import subprocess
import sys

from benchmarks.harness import runner as runner_mod
from benchmarks.harness import scanners as scanners_mod
from benchmarks.harness.engine_result import done
from benchmarks.harness.ground_truth import DATASET_SPECS, DatasetSpec
from benchmarks.harness.report import published

from .conftest import REPO_ROOT
from .harness_support import make_dataset, result_of, run_cli, table_of


def _section(name: str, *scanners: str, figure: str = "1.000") -> str:
    rows = "".join(f"| {s} | ALL | 1 | 0 | 0 | 1 | {figure} |\n" for s in scanners)
    return f"# Benchmark — {name}\n\n## Overall\n\n{rows}"


def test_should_keep_the_sections_of_datasets_a_run_did_not_measure():
    old = published("", [_section("go_suite", "gosec"), _section("owasp", "semgrep", figure="0.100")], "t1")
    new = published(old, [_section("owasp", "semgrep", figure="0.900")], "t2")
    assert "# Benchmark — go_suite" in new and "0.900" in new and "0.100" not in new
    assert new.index("# Benchmark — go_suite") < new.index("# Benchmark — owasp")
    assert new.count("# FortKnoxx Benchmark Results") == 1
    go, owasp = new.split("# Benchmark — ")[1:]
    assert "`t1`" in go and "`t2`" in owasp


def test_should_not_drop_a_published_scanner_row(caplog):
    old = published("", [_section("go_suite", "semgrep", "gosec", figure="0.100")], "t1")
    new = published(old, [_section("go_suite", "semgrep", figure="0.900")], "t2")
    assert "| gosec |" in new and "0.900" not in new
    assert "gosec" in caplog.text


_HAND_WRITTEN = """# FortKnoxx Benchmark Results

Measured on commit `fa1973d` on 2026-12-23, one dataset at a time, with:

"""


def test_should_keep_the_caveats_when_publishing_over_a_hand_written_page():
    current = (REPO_ROOT / "docs" / "benchmarks" / "latest.md").read_text()
    new = published(current, [_section("go_suite", "semgrep", "bandit", "gosec", "fortknoxx")], "t2")
    head = " ".join(new.split("# Benchmark — ")[0].split())
    assert "synthetic test suites" in head
    assert "don't predict accuracy on real applications" in head
    assert "`benchmarks/dast/README.md`" in head
    assert "Registry rules can change" in head


def test_should_say_which_commit_a_kept_section_was_measured_on():
    old = _HAND_WRITTEN + _section("owasp", "semgrep")
    new = published(old, [_section("go_suite", "gosec")], "t2")
    kept = new.split("# Benchmark — owasp")[1].split("# Benchmark — ")[0]
    assert "commit `fa1973d` on 2026-12-23" in kept
    again = published(new, [_section("go_suite", "gosec")], "t3")
    assert again.count("commit `fa1973d` on 2026-12-23") == 1


def test_should_keep_other_sections_when_the_runner_publishes(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    latest = tmp_path / "repo" / "docs" / "benchmarks" / "latest.md"
    latest.parent.mkdir(parents=True)
    latest.write_text(_section("juliet_java", "semgrep"))
    assert run_cli(tmp_path, monkeypatch, "bandit")[0] == 0
    text = latest.read_text()
    assert "# Benchmark — juliet_java" in text and "# Benchmark — go_suite" in text


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _second_dataset(tmp_path, monkeypatch) -> None:
    """A one-case SecurityEval layout next to the ``go_suite`` one."""
    root = tmp_path / "se"
    code = root / "Testcases_Insecure_Code" / "CWE-89"
    code.mkdir(parents=True)
    (code / "a.py").write_text("x = 1\n")
    (root / "dataset.json").write_text(json.dumps([{"ID": "CWE-89_a.py"}]))
    spec = DATASET_SPECS["security_eval"]
    monkeypatch.setitem(
        DATASET_SPECS, "security_eval", DatasetSpec(spec.name, spec.scan_subdir, spec.case_id_for, root=root)
    )


def test_should_record_the_source_state_from_before_the_run_wrote_anything(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    _second_dataset(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    monkeypatch.setattr(runner_mod, "REPO_ROOT", repo)
    runner = runner_mod.BenchmarkRunner(
        ["go_suite", "security_eval"], ["bandit"], output_dir=tmp_path / "out", publish_date="2026-12-24"
    )
    runs = runner.run()
    assert [r.status for r in runs] == ["completed", "completed"]
    assert [r.provenance["source"]["dirty"] for r in runs] == [False, False]


def test_should_report_soundness_violations_from_any_repeat(tmp_path, monkeypatch, capsys):
    cases = {"cmd": ("CWE-78", True, "import os\ndef h():\n    os.system('ls')\n")}
    make_dataset(tmp_path, monkeypatch, cases)
    reports = iter([True, False])

    def fake(binary, target, **kwargs):
        row = {"path": f"{target}/cmd.py", "start": {"line": 3}, "extra": {"metadata": {"cwe": ["CWE-78"]}}}
        return ([row] if next(reports) else []), []

    monkeypatch.setattr(scanners_mod, "run_semgrep", fake)
    monkeypatch.setattr(scanners_mod, "_semgrep_bin", lambda: "semgrep")
    # The real bandit reports os.system on every run, which would give both runs a violation.
    monkeypatch.setitem(scanners_mod.SCANNERS, "bandit", lambda target: done("bandit", []))
    code, out = run_cli(tmp_path, monkeypatch, "fortknoxx", "--repeat", "2", "--publish-date", "2026-12-24")
    assert code == 0
    per_run = result_of(out)["repeat"]["per_run"]
    assert [run["soundness"]["violations"] for run in per_run] == [1, 0]
    expected = {"checked": True, "violations": 1, "case_ids": ["cmd"]}
    assert result_of(out)["soundness"] == expected
    history = tmp_path / "repo" / "docs" / "benchmarks" / "history" / "2026-12-24-go_suite.json"
    assert json.loads(history.read_text())["soundness"] == expected
    assert "1 soundness violation(s): cmd" in capsys.readouterr().out
    assert "removed: **1**" in table_of(out)
    assert "soundness figure covers every run" in table_of(out)


def test_should_say_the_needs_review_column_is_not_measured(tmp_path, monkeypatch):
    make_dataset(tmp_path, monkeypatch)
    _, out = run_cli(tmp_path, monkeypatch, "bandit")
    assert "not measured" in table_of(out)


def test_should_show_both_dast_precision_figures_and_wildcard_hits(tmp_path):
    score = {
        "app": "a", "precision_strict": 1.0, "precision_with_hardening": 1.0, "precision_all_findings": 0.5,
        "precision_without_wildcards": 0.25, "main_list": {}, "scan": {},
        "tier_a": {"score": "1/1", "hit_by_wildcard": ["cors"]}, "tier_b": {"score": "0/0", "hit_by_wildcard": []},
    }  # fmt: skip
    (tmp_path / "a.json").write_text(json.dumps({"score": score}))
    shown = subprocess.run(
        [sys.executable, "-m", "benchmarks.dast.show", str(tmp_path)],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=60, check=True,
    ).stdout  # fmt: skip
    for needle in ("main list", "all findings 0.5", "without wildcards 0.25", "cors"):
        assert needle in shown
