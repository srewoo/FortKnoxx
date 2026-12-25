"""Dot folders, relative checkout paths, hostile settings files, dependency folders and unbuilt JVM code."""

from __future__ import annotations

import asyncio
import os
import time

import pytest

from engines.sast_config import run_semgrep
from scanners import repo_controls, spotbugs_scanner
from scanners.bandit_scanner import BanditScanner
from scanners.control_entries import count_entries
from scanners.eslint_scanner import ESLintSecurityScanner
from scanners.problems import ScannerNotRun, start_collecting, start_notes
from scanners.quality.shellcheck_scanner import ShellCheckScanner
from services.scan_pipeline import collect, repo_clone
from services.scan_pipeline.core_runners import resolve_semgrep
from services.scan_pipeline.spec import ScannerSpec
from services.scan_pipeline.tracking import ScanContext
from utils.scanner_health import ScanExecutionReport

from .helpers import needs, run, write

EVAL = "eval(a);\n"
SCRIPT = "#!/bin/sh\nrm -rf $1/\ncd /tmp\nrm x\n"


def _linted(repo):
    found, _, _ = run(ESLintSecurityScanner().scan, str(repo))
    return sorted({str(f["file_path"]).split(f"{repo.name}/")[-1] for f in found})


@needs("eslint")
def test_eslintignore_wins_over_the_dot_file_rule(tmp_path):
    ignore = "\ufeff.storybook/\n.hid.js\n"
    files = {".eslintignore": ignore, ".storybook/main.js": EVAL, ".hid.js": EVAL, ".other/o.js": EVAL}
    assert _linted(write(tmp_path / "repo", files)) == [".other/o.js"]


@needs("eslint")
def test_dot_folders_inside_dependencies_are_not_linted(tmp_path):
    files = {
        "a.js": EVAL,
        ".storybook/main.js": EVAL,
        "node_modules/.vite/deps/dep.js": EVAL,
        "node_modules/.prisma/client/index.js": EVAL,
        "pkg/node_modules/.c/d.js": EVAL,
    }
    assert _linted(write(tmp_path / "repo", files)) == [".storybook/main.js", "a.js"]


@needs("eslint")
def test_a_dependency_the_repository_asks_for_is_still_linted(tmp_path):
    files = {".eslintignore": "!node_modules/x/\n/b.js\n", "node_modules/x/i.js": EVAL, "b.js": EVAL}
    assert _linted(write(tmp_path / "repo", {**files, "s/b.js": EVAL})) == ["node_modules/x/i.js", "s/b.js"]


def test_a_relative_clone_directory_is_made_absolute(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", "work")
    expected = os.path.join(os.getcwd(), "work")
    assert repo_clone.clone_base_dir() == expected
    assert repo_clone.get_secure_clone_dir("abc") == os.path.join(expected, "abc")


@pytest.mark.parametrize("value", ["!!bool foo", '!!int ""', '!!float ""', "!!timestamp nope"])
def test_a_file_the_parser_chokes_on_does_not_stop_the_scanner(tmp_path, value):
    write(tmp_path, {".checkov.yaml": f"x: {value}\n"})
    (control,) = repo_controls.suppression_files(str(tmp_path))
    assert control.entries == 1
    ran: list[bool] = []

    async def scan(_ctx):
        ran.append(True)
        return []

    report = ScanExecutionReport(scan_id="s")
    ctx = ScanContext("r", "s", str(tmp_path), object(), None, None, report)
    asyncio.run(collect.run_spec(ScannerSpec("checkov", None, scan), ctx))
    assert ran and report.scanner_details["checkov"]["status"] == "success"


@pytest.mark.parametrize(
    ("name", "text"), [("a.yaml", "x: 1" + ":1" * 40_000), ("a.toml", "[a]\n" * 20_000)], ids=["yaml", "toml"]
)
def test_a_large_settings_file_is_not_parsed(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    started = time.monotonic()
    assert count_entries(tmp_path / name) is None
    assert time.monotonic() - started < 1


def test_a_large_list_of_lines_is_still_counted(tmp_path):
    (tmp_path / ".trivyignore").write_text("CVE-2019-19844\n" * 10_000)
    assert count_entries(tmp_path / ".trivyignore") == 10_000


def _controls(repo):
    return {(c.path, c.tool): c.in_effect for c in repo_controls.suppression_files(str(repo))}


@needs("shellcheck")
def test_shellcheck_settings_under_vendor_hide_nothing(tmp_path):
    # ShellCheck runs with --norc (ADR-019): the file is not read, so nothing has to be named.
    repo = write(tmp_path, {"vendor/a.sh": SCRIPT})
    before, _, _ = run(ShellCheckScanner().scan, str(repo))
    write(repo, {"vendor/.shellcheckrc": "disable=SC2086,SC2115,SC2164\n"})
    after, _, _ = run(ShellCheckScanner().scan, str(repo))
    assert before and len(after) == len(before)
    assert not any(_controls(repo).values())
    assert not repo_controls.report_repo_controls("shellcheck", str(repo))


@needs("bandit")
@pytest.mark.parametrize("folder", ["node_modules", "venv", "vendor"])
def test_bandit_settings_in_dependency_folders_hide_nothing(tmp_path, folder):
    # Bandit runs with its own --ini (ADR-019): a .bandit anywhere in the repository is not obeyed.
    repo = write(tmp_path, {"a.py": "password = 'hunter2secret'\n"})
    write(repo, {f"{folder}/.bandit": "[bandit]\nskips = B105\n"})
    found, _, _ = run(BanditScanner().scan, str(repo))
    assert found
    assert not any(_controls(repo).values())
    assert not repo_controls.report_repo_controls("bandit", str(repo))


def test_files_a_wrapper_never_reads_are_not_named(tmp_path):
    write(tmp_path, {"node_modules/x/.shellcheckrc": "disable=SC2086\n", "a.sh": SCRIPT})
    assert _controls(tmp_path) == {}
    assert repo_controls.report_repo_controls("shellcheck", str(tmp_path)) == []


@pytest.mark.skipif(resolve_semgrep() is None, reason="semgrep is not installed")
def test_nested_semgrepignore_under_vendor_counts_beside_a_root_one(tmp_path):
    rule = (
        "rules:\n- id: t\n  pattern-regex: TOKENX\n  message: t\n  languages: [generic]\n  severity: ERROR\n"
    )
    (tmp_path / "rule.yml").write_text(rule)
    files = {".semgrepignore": "zzz\n", "vendor/.semgrepignore": "b.txt\n", "vendor/b.txt": "TOKENX\n"}
    repo = write(tmp_path / "repo", files)
    start_collecting(), start_notes()
    results, _ = run_semgrep(resolve_semgrep(), str(repo), configs=[str(tmp_path / "rule.yml")])
    assert results == []
    assert _controls(repo)[("vendor/.semgrepignore", "semgrep")]


def test_a_linked_eslintignore_is_not_in_effect(tmp_path):
    (tmp_path / "elsewhere").write_text("a.js\n")
    (tmp_path / ".eslintignore").symlink_to(tmp_path / "elsewhere")
    assert _controls(tmp_path) == {(".eslintignore", "eslint"): False}
    assert repo_controls.report_repo_controls("eslint", str(tmp_path)) == []


def _spotbugs(tmp_path, monkeypatch, files):
    analysed: list[str] = []

    async def fake(class_dir, _repo):
        analysed.append(os.path.relpath(class_dir, tmp_path))
        return []

    monkeypatch.setattr(spotbugs_scanner, "_is_spotbugs_installed", lambda: True)
    monkeypatch.setattr(spotbugs_scanner, "_scan_directory", fake)
    run(spotbugs_scanner.scan, str(write(tmp_path, files)))
    return sorted(analysed)


@pytest.mark.parametrize("extra", [{"bin/run.sh": "x\n"}, {"target/classes/app.properties": "x\n"}])
def test_an_output_folder_without_classes_is_not_built(tmp_path, monkeypatch, extra):
    with pytest.raises(ScannerNotRun):
        _spotbugs(tmp_path, monkeypatch, {"src/A.kt": "class A\n", **extra})


@pytest.mark.parametrize("built", ["target/classes/com/x/A.class", "bin/app.jar"])
def test_an_output_folder_with_classes_is_analysed(tmp_path, monkeypatch, built):
    analysed = _spotbugs(tmp_path, monkeypatch, {"src/A.kt": "class A\n", built: "x"})
    assert built.rsplit("/", 1)[0].split("/com")[0] in analysed
