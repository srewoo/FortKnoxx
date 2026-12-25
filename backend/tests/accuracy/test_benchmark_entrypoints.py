"""``make benchmark`` and the workflows that run it."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest
import yaml

from .conftest import REPO_ROOT

WORKFLOWS = REPO_ROOT / ".github" / "workflows"


@pytest.mark.skipif(shutil.which("make") is None, reason="make not installed")
def test_make_benchmark_reaches_the_harness(tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    run = subprocess.run(
        ["make", "-o", "benchmark-fetch", "benchmark", "DATASETS=no_such_dataset",
         "SCANNERS=bandit", f"BENCH_PYTHON={sys.executable}",
         f"BENCH_ARGS=--no-latest --output-dir {tmp_path}"],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=120, env=env,
    )  # fmt: skip
    output = run.stdout + run.stderr
    assert "ModuleNotFoundError" not in output and "No module named" not in output
    assert "unknown dataset" in output
    assert run.returncode != 0


FLOORS_COMMAND = "python -m benchmarks.harness.floors "
SKIP_GUARD = '! grep -q "^SKIPPED" "$RUNNER_TEMP/tests.txt"'


def _workflow(name: str) -> tuple[dict, str]:
    text = (WORKFLOWS / name).read_text()
    return yaml.safe_load(text), text


def _commands(step: dict) -> list[str]:
    """The step's shell commands, one per entry, with continuation lines joined."""
    script = step.get("run", "").replace("\\\n", " ")
    return [" ".join(line.split()) for line in script.splitlines() if line.strip()]


def _step(doc: dict, job: str, name: str) -> dict:
    (step,) = (s for s in doc["jobs"][job]["steps"] if s.get("name") == name)
    assert not step.get("continue-on-error") and not doc["jobs"][job].get("continue-on-error")
    return step


def _assert_floors_gate(doc: dict, job: str, when: str | None) -> None:
    step = _step(doc, job, "Floors")
    assert step.get("if") == when
    (command,) = _commands(step)
    assert command.startswith(FLOORS_COMMAND) and "||" not in command


def _assert_skips_fail(doc: dict, job: str, name: str) -> str:
    step = _step(doc, job, name)
    commands = _commands(step)
    # ``bash`` adds pipefail, so a failing pytest is not hidden by ``tee``.
    assert step["shell"] == "bash" and "if" not in step
    assert commands[-1] == SKIP_GUARD
    assert "pytest" in commands[-2] and " -rs " in commands[-2]
    return commands[-2]


def test_every_pull_request_runs_the_harness_tests_and_the_go_floor():
    doc, text = _workflow("benchmark.yml")
    triggers = doc.get("on", doc.get(True))  # YAML 1.1 reads the key "on" as true
    assert triggers["pull_request"] is None  # no path filter: every pull request
    assert "if" not in doc["jobs"]["go-suite"]
    unit = _commands(_step(doc, "go-suite", "Harness unit tests"))
    assert unit == ["python -m pytest -q -p no:cacheprovider benchmarks/harness"]
    tests = _assert_skips_fail(doc, "go-suite", "Harness behaviour, rule fixtures and the soundness gate")
    assert "tests/accuracy" in tests and "tests/test_custom_semgrep_rules.py" in tests
    (run,) = _commands(_step(doc, "go-suite", "Go suite"))
    assert run.startswith("python -m benchmarks.harness.runner --datasets go_suite ")
    _assert_floors_gate(doc, "go-suite", when=None)
    assert "secrets." not in text


def test_the_nightly_run_checks_floors_and_keeps_the_results():
    doc, text = _workflow("benchmark-nightly.yml")
    triggers = doc.get("on", doc.get(True))
    assert "schedule" in triggers and "workflow_dispatch" in triggers
    (run,) = _commands(_step(doc, "sast", "Benchmark"))
    assert "--datasets owasp_benchmark,security_eval,juliet_java " in run
    _assert_floors_gate(doc, "sast", when="always()")
    assert _step(doc, "sast", "Upload result files")["uses"] == "actions/upload-artifact@v4"
    _assert_skips_fail(doc, "dataset-tests", "Tests that skip in the main CI run")
    assert "secrets." not in text
