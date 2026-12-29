"""The rule pack: what it contains, and what the real engine finds with it.

Every line marked ``VULN:CWE-n`` in ``apps/`` must be reported and no other
line may be: the unmarked neighbours are the safe twins.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from rules.gen_crossfile import LANGUAGES, render
from scanners.cross_file.command import RULES, build, rules_file
from scanners.cross_file.report import parse, rule_name

from .support import APPS, NO_ENGINE, engine

FAMILIES = {"CWE-89", "CWE-78", "CWE-22", "CWE-918", "CWE-94"}
CASES = {
    "spring": "java",
    "jaxrs": "java",
    "servlet": "java",
    "flask": "python",
    "django": "python",
    "fastapi": "python",
    "reexport": "python",
    "express": "javascript",
    "nest": "javascript",
    "tsalias": "javascript",
}


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_committed_rules_are_what_the_generator_writes(language):
    assert rules_file(language).read_text() == render(language)


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_rule_is_a_cross_file_taint_rule_with_a_weakness(language):
    rules = yaml.safe_load(rules_file(language).read_text())["rules"]
    assert {rule["metadata"]["cwe"] for rule in rules} == FAMILIES
    for rule in rules:
        assert rule["mode"] == "taint"
        assert rule["options"]["taint_interfile"] is True
        assert rule["metadata"]["finding_severity"] in {"critical", "high"}
        assert rule["pattern-sources"] and rule["pattern-sinks"]


def test_the_rules_are_not_where_semgrep_loads_them():
    assert RULES.name == "crossfile" and RULES.parent.name == "rules"


def _marked(app: Path) -> set[tuple[str, int, str]]:
    found = set()
    for path in app.rglob("*"):
        if path.is_file():
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if match := re.search(r"VULN:(CWE-\d+)", line):
                    found.add((path.relative_to(app).as_posix(), number, match[1]))
    return found


def _scan(app: str, *, interfile: bool = True) -> set[tuple[str, int, str]]:
    cmd = build(engine(), rules_file(CASES.get(app, "javascript")))
    if not interfile:
        cmd[cmd.index("--enable-interfile")] = "--taint-intrafile"
    done = subprocess.run(cmd, cwd=APPS / app, capture_output=True, text=True, timeout=120)  # noqa: S603
    report = parse(done.stdout)
    assert report is not None and report.errors == [], done.stderr[-2000:]
    assert all(rule_name(r.check_id).startswith("fortknoxx-crossfile-") for r in report.results)
    return {(r.path, r.start.line, r.extra.metadata["cwe"]) for r in report.results}


@pytest.mark.skipif(engine() is None, reason=NO_ENGINE)
@pytest.mark.parametrize("app", CASES)
def test_the_engine_reports_exactly_the_marked_lines(app):
    assert _marked(APPS / app)
    assert _scan(app) == _marked(APPS / app)


@pytest.mark.skipif(engine() is None, reason=NO_ENGINE)
@pytest.mark.parametrize("app", CASES)
def test_nothing_is_found_without_the_cross_file_search(app):
    """Otherwise the fixture would prove nothing about following calls across files."""
    assert _scan(app, interfile=False) == set()


@pytest.mark.skipif(engine() is None, reason=NO_ENGINE)
def test_a_checkout_inside_a_git_repository_is_still_read(tmp_path):
    shutil.copytree(APPS / "flask", tmp_path / "checkout")
    git = ["git", "-C", str(tmp_path), "-c", "user.email=ci@example.invalid", "-c", "user.name=ci"]
    for step in (["init", "-q"], ["add", "."], ["commit", "-qm", "outer"]):
        subprocess.run([*git, *step], check=True)  # noqa: S603
    cmd = build(engine(), rules_file("python"))
    done = subprocess.run(cmd, cwd=tmp_path / "checkout", capture_output=True, text=True, timeout=120)  # noqa: S603
    assert len(parse(done.stdout).results) == len(_marked(APPS / "flask"))


@pytest.mark.skipif(engine() is None, reason=NO_ENGINE)
def test_a_flow_from_javascript_into_typescript_is_not_followed():
    """A known limit, stated in every report. An engine upgrade that lifts it shows up here."""
    assert _scan("jsts") == set()
