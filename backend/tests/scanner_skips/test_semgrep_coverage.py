"""Semgrep: nothing is skipped silently, and comments cannot hide a finding (real binary)."""

from __future__ import annotations

import pytest

from engines.sast_config import run_semgrep
from scanners.problems import start_collecting, start_notes
from services.scan_pipeline.core_runners import resolve_semgrep

from .helpers import write

RULE = (
    "rules:\n- id: no-eval\n  pattern: eval(...)\n  message: eval\n  languages: [python]\n"
    "  severity: ERROR\n"
)
SEMGREP = resolve_semgrep()
pytestmark = pytest.mark.skipif(SEMGREP is None, reason="semgrep is not installed")


def _scan(tmp_path, files):
    repo = write(tmp_path / "repo", files)
    (tmp_path / "rule.yml").write_text(RULE)
    problems, notes = start_collecting(), start_notes()
    results, _ = run_semgrep(SEMGREP, str(repo), configs=[str(tmp_path / "rule.yml")])
    paths = sorted({r["path"].removeprefix(f"{repo}/") for r in results})
    return results, paths, problems, notes


def test_tests_are_scanned_and_dependency_skips_are_counted(tmp_path):
    files = {
        "src/a.py": "eval(x)\n",
        "tests/b.py": "eval(x)\n",
        "test/c.py": "eval(x)\n",
        "vendor/d.py": "eval(x)\n",
        "node_modules/p/e.py": "eval(x)\n",
        ".git/hooks/f.py": "eval(x)\n",  # not the repository's content: never counted
    }
    _, paths, problems, notes = _scan(tmp_path, files)
    assert paths == ["src/a.py", "test/c.py", "tests/b.py"]
    assert not problems
    assert any("skipped 2 files" in n and "dependency" in n for n in notes), notes


def test_a_file_over_the_size_limit_makes_the_run_partial(tmp_path):
    _, paths, problems, _ = _scan(tmp_path, {"a.py": "eval(x)\n", "big.py": "eval(x)\n" + "#" * 5_100_000})
    assert paths == ["a.py"]
    assert any("big.py" in p and "size limit" in p for p in problems), problems


def test_a_file_over_semgreps_default_limit_is_scanned(tmp_path):
    _, paths, problems, _ = _scan(tmp_path, {"big.py": "eval(x)\n" + "#" * 1_100_000})
    assert paths == ["big.py"] and not problems


def test_the_repositorys_own_semgrepignore_is_honoured(tmp_path):
    _, paths, _, _ = _scan(
        tmp_path, {".semgrepignore": "src/\n", "src/a.py": "eval(x)\n", "b.py": "eval(x)\n"}
    )
    assert paths == ["b.py"]


def test_nosemgrep_is_reported_and_marked(tmp_path):
    code = "eval(x)  # nosemgrep\neval(x)\n# nosemgrep\neval(y)\n"
    results, _, _, _ = _scan(tmp_path, {"a.py": code})
    marks = {r["start"]["line"]: r.get("inline_suppression") for r in results}
    assert marks == {1: "# nosemgrep", 2: None, 4: "# nosemgrep"}
    assert [r.get("inline_suppressed") for r in results] == [True, None, True]
