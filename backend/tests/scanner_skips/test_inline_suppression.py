"""Comments that hide findings: every tool reports them anyway, marked (real binaries)."""

from __future__ import annotations

import subprocess

from scanners import gosec_scanner
from scanners.bandit_scanner import BanditScanner
from scanners.eslint_scanner import ESLintSecurityScanner
from scanners.quality.flake8_scanner import Flake8Scanner
from scanners.quality.hadolint_scanner import HadolintScanner
from scanners.quality.pylint_scanner import PylintScanner
from scanners.quality.shellcheck_scanner import ShellCheckScanner
from scanners.quality.sqlfluff_scanner import scan as sqlfluff_scan
from scanners.trufflehog_scanner import TruffleHogScanner
from services.scan_pipeline.core_runners import run_checkov_scan, run_gitleaks_scan

from .helpers import hidden, needs, run, write

TOKEN_A = "ghp_" + "R4nD0mQ7xK2pL9vW3sT8yB1cF6hJ5mN0aZqE"
TOKEN_B = "ghp_" + "Z9nD0mQ7xK2pL9vW3sT8yB1cF6hJ5mN0aZqA"


@needs("bandit")
def test_bandit_nosec(tmp_path):
    code = 'import subprocess\nsubprocess.call("ls", shell=True)  # nosec\neval(input())\n'
    found, problems, _ = run(BanditScanner().scan, str(write(tmp_path, {"a.py": code})))
    assert hidden(found) == {2: "# nosec"} and not problems
    assert any(f["line_start"] == 3 and not f.get("inline_suppressed") for f in found)


@needs("flake8")
def test_flake8_noqa(tmp_path):
    repo = write(tmp_path, {"a.py": "import os  # noqa\nimport sys\n"})
    found, _, _ = run(Flake8Scanner().scan, str(repo))
    assert hidden(found) == {1: "# noqa"}
    assert any(f["line_start"] == 2 and not f.get("inline_suppressed") for f in found)


@needs("pylint")
def test_pylint_disable_comment(tmp_path):
    repo = write(
        tmp_path, {"a.py": "import os  # pylint: disable=unused-import\n", "b.py": "# pylint: skip-file\n"}
    )
    found, _, notes = run(PylintScanner().scan, str(repo))
    assert hidden(found) == {1: "# pylint: disable=unused-import"}
    assert any("b.py" in n for n in notes), notes


@needs("hadolint")
def test_hadolint_ignore_pragma(tmp_path):
    repo = write(
        tmp_path, {"Dockerfile": "FROM ubuntu:22.04\n# hadolint ignore=DL3008\nRUN apt-get install curl\n"}
    )
    found, _, _ = run(HadolintScanner().scan, str(repo))
    assert "# hadolint ignore=DL3008" in hidden(found).values()
    assert any(not f.get("inline_suppressed") for f in found)


@needs("shellcheck")
def test_shellcheck_disable(tmp_path):
    repo = write(tmp_path, {"a.sh": "#!/bin/bash\n# shellcheck disable=SC2115\nrm -rf $1/\n"})
    found, problems, _ = run(ShellCheckScanner().scan, str(repo))
    assert hidden(found) == {3: "# shellcheck disable=SC2115"} and not problems


@needs("sqlfluff")
def test_sqlfluff_noqa(tmp_path):
    repo = write(tmp_path, {"q.sql": "SELECT a  from t; -- noqa\n"})
    found, _, _ = run(sqlfluff_scan, str(repo))
    assert set(hidden(found).values()) == {"-- noqa"}


@needs("gitleaks")
def test_gitleaks_allow(tmp_path):
    repo = write(tmp_path, {"s.py": f'a = "{TOKEN_A}"  # gitleaks:allow\nb = "{TOKEN_B}"\n'})
    found, _, _ = run(run_gitleaks_scan, str(repo))
    marks = {f["StartLine"]: f.get("inline_suppression") for f in found}
    assert marks == {1: "# gitleaks:allow", 2: None}


@needs("trufflehog")
def test_trufflehog_ignore(tmp_path):
    repo = write(tmp_path, {"s.py": f'a = "{TOKEN_A}"  # trufflehog:ignore\nb = "{TOKEN_B}"\n'})
    commit = ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"]
    for command in (["git", "init", "-q"], ["git", "add", "-A"], commit):
        subprocess.run(command, cwd=repo, check=True)
    found, _, _ = run(TruffleHogScanner().scan, str(repo))
    assert hidden(found) == {1: "# trufflehog:ignore"}
    assert sorted(f["line_start"] for f in found) == [1, 2]


@needs("checkov")
def test_checkov_skip_comments(tmp_path):
    body = 'resource "aws_s3_bucket" "b" {\n  #checkov:skip=CKV_AWS_18:no\n  #bridgecrew:skip=CKV_AWS_21\n'
    repo = write(tmp_path, {"main.tf": body + '  bucket = "x"\n}\n'})
    found, _, _ = run(run_checkov_scan, str(repo))
    marked = {f["check_id"]: f["inline_suppression"] for f in found if f.get("inline_suppressed")}
    assert marked == {
        "CKV_AWS_18": "checkov:skip=CKV_AWS_18: no",
        "CKV_AWS_21": "checkov:skip=CKV_AWS_21: No comment provided",
    }


@needs("eslint")
def test_eslint_directives_and_rule_config_comments(tmp_path):
    code = (
        "eval(a); // eslint-disable-line\n// eslint-disable-next-line no-eval\neval(b);\n"
        "/* eslint no-eval: off */\neval(c);\n"
    )
    found, _, _ = run(ESLintSecurityScanner().scan, str(write(tmp_path, {"a.js": code})))
    marks = {f["line_start"]: f["inline_suppression"] for f in found if f["category"] == "eslint-no-eval"}
    assert marks == {
        1: "// eslint-disable-line",
        3: "// eslint-disable-next-line no-eval",
        5: "/* eslint no-eval: off */",
    }


def test_the_marks_survive_aggregation():
    from services.scan_aggregator import ScanAggregator

    mark = {"inline_suppressed": True, "inline_suppression": "# nosemgrep"}
    aggregator = ScanAggregator(repo_id="r", scan_id="s")
    aggregator.add_semgrep(
        [{"path": "a.py", "check_id": "x", "start": {"line": 1}, "end": {"line": 1}, **mark}]
    )
    aggregator.add_gitleaks([{"File": "a.py", "StartLine": 1, "EndLine": 1, **mark}])
    aggregator.add_checkov([{"check_id": "CKV", "file_path": "main.tf", **mark}])
    assert [v.get("inline_suppression") for v in aggregator.vulnerabilities] == ["# nosemgrep"] * 3


@needs("gosec")
def test_gosec_nosec(tmp_path):
    # No imports: gosec needs no toolchain match for this, so it runs on any machine.
    code = (
        'package main\n\nfunc main() {\n\tpassword := "f62e5bcda4fae4f82370da0c6f20697b" // #nosec G101\n'
        '\tapiPassword := "a9Kd83LmQp12ZxRt90Vb"\n\t_, _ = password, apiPassword\n}\n'
    )
    repo = write(tmp_path, {"go.mod": "module x\n\ngo 1.21\n", "main.go": code})
    found, problems, _ = run(gosec_scanner.scan, str(repo))
    assert hidden(found) == {4: "// #nosec G101"} and not problems
    assert sorted(f["line_start"] for f in found) == [4, 5]
