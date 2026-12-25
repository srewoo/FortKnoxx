"""A scanner that could not read the patched file has not said the finding is gone.

Real scanners; only the language model is replaced.
"""

from __future__ import annotations

import shutil

import pytest

from services import fix_patch
from tests.test_fix_verification import _diff, _run


def _needs(tool: str):
    return pytest.mark.skipif(shutil.which(tool) is None, reason=f"needs {tool}")


def _unverified(result) -> dict:
    assert result.verification["verified"] is False, result.verification
    return result.verification["steps"]["finding_gone"]


JS = "function f(x) {\n  return eval(x);\n}\nmodule.exports = f;\n"
TS = "export function f(x) {\n  return eval(x);\n}\n"
_JS_RULE = {
    "detected_by": "ESLint",
    "category": "eslint-security/detect-eval-with-expression",
    "line_start": 2,
}


@_needs("eslint")
@pytest.mark.parametrize(
    ("name", "source", "patched"),
    [
        ("a.js", JS, JS + "function g(o) { with (o) { return 1; } }\n"),
        ("a.js", JS, JS + "let q = 1; let q = 2;\n"),
        ("a.ts", TS, TS.replace("f(x)", "f(x: string)")),
    ],
    ids=["with-in-a-module", "redeclared", "type-annotation"],
)
def test_a_file_eslint_cannot_parse_is_not_checked(tmp_path, name, source, patched):
    result = _run(tmp_path, _diff(source, patched, name), source, name, **_JS_RULE)
    gone = _unverified(result)
    assert gone["status"] == "not_checked" and "could not analyse" in gone["reason"], result.verification


@_needs("eslint")
@pytest.mark.parametrize(
    "patched",
    [JS + "class A { y = 1; }\n", JS.replace("eval(x)", "eval(x?.trim())") + "class A { #p; }\n"],
    ids=["class-field", "private-field"],
)
def test_newer_syntax_does_not_hide_the_finding_from_eslint(tmp_path, patched):
    result = _run(tmp_path, _diff(JS, patched, "a.js"), JS, "a.js", **_JS_RULE)
    assert _unverified(result)["status"] == "failed", result.verification


@_needs("eslint")
def test_a_real_javascript_fix_next_to_newer_syntax_is_verified(tmp_path):
    source = JS + "class A { y = 1; }\n"
    patched = source.replace("eval(x)", "Number(x)")
    result = _run(tmp_path, _diff(source, patched, "a.js"), source, "a.js", **_JS_RULE)
    assert result.verification["verified"] is True, result.verification


def test_a_file_bandit_reports_as_unreadable_is_not_checked(tmp_path, monkeypatch):
    """An older Bandit interpreter meeting newer syntax: exit 0, no results, one entry in ``errors``.

    Only the process is replaced; the report is Bandit 1.7/1.8's own ``errors`` shape.
    """
    import json
    import subprocess

    from utils import scanner_proc

    real = scanner_proc.run
    clean = "def run(cmd):\n    return int(cmd)\n"
    source = "def run(cmd):\n    return eval(cmd)\n"

    def fake(cmd, *args, **kwargs):
        done = real(cmd, *args, **kwargs)
        if not str(cmd[0]).endswith("bandit") or "/patched" not in str(cmd[2]):
            return done
        report = json.loads(done.stdout)
        report["errors"] = [
            {"filename": f"{cmd[2]}/app.py", "reason": "syntax error while parsing AST from file"}
        ]
        report["results"] = []
        return subprocess.CompletedProcess(cmd, 0, json.dumps(report), "")

    monkeypatch.setattr(scanner_proc, "run", fake)
    result = _run(tmp_path, _diff(source, clean), source, line_start=2)
    gone = _unverified(result)
    assert gone["status"] == "not_checked" and "could not" in gone["reason"], result.verification


@_needs("semgrep")
def test_a_file_too_large_for_semgrep_is_not_checked(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_SEMGREP_REGISTRY", "0")  # no rule downloads from a test
    source = "import jwt\n\n\ndef read(token, key):\n    return jwt.decode(token, key)\n"
    fixed = source.replace("key)\n", 'key, algorithms=["HS256"])\n').replace(
        'def read(token, key, algorithms=["HS256"])', "def read(token, key)"
    )
    padded = fixed + "# " + "x" * 5_000_001 + "\n"  # over the limit the product gives Semgrep
    rule = {
        "detected_by": "Semgrep",
        "category": "rules.fortknoxx.fortknoxx-jwt-unpinned-alg-python",
        "line_start": 5,
    }
    result = _run(tmp_path, _diff(source, padded), source, **rule)
    gone = _unverified(result)
    assert gone["status"] == "not_checked" and "larger" in gone["reason"], result.verification


DOCKER = "FROM ubuntu:latest\nRUN apt-get update \\\n    && apt-get clean\n"
_TAG_RULE = {
    "detected_by": "Checkov",
    "category": "iac-misconfiguration",
    "line_start": 1,
    "title": "Ensure the base image uses a non latest version tag",
}


@_needs("checkov")
@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.prod"])
def test_a_real_dockerfile_fix_is_verified(tmp_path, name):
    patched = DOCKER.replace("ubuntu:latest", "ubuntu:22.04")
    result = _run(tmp_path, _diff(DOCKER, patched, name), DOCKER, name, **_TAG_RULE)
    assert result.verification["verified"] is True, result.verification


@_needs("checkov")
def test_a_dockerfile_broken_by_the_patch_fails(tmp_path):
    # "FRM" leaves the file without a FROM instruction Docker would accept.
    patched = DOCKER.replace("FROM ubuntu:latest", "FRM ubuntu:22.04")
    result = _run(tmp_path, _diff(DOCKER, patched, "Dockerfile"), DOCKER, "Dockerfile", **_TAG_RULE)
    assert _unverified(result)["status"] == "failed", result.verification


POD = """apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
    - name: web
      image: nginx
      securityContext:
        privileged: true
"""
SERVICE = "---\napiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  ports:\n    - port: 80\n"
_POD_RULE = {
    "detected_by": "Checkov",
    "category": "iac-misconfiguration",
    "line_start": 1,
    "title": "Container should not be privileged",
}


@_needs("checkov")
def test_making_the_resource_unrecognisable_beside_another_one_is_not_a_fix(tmp_path):
    patched = POD.replace("kind: Pod", "kind: Podx") + SERVICE
    result = _run(tmp_path, _diff(POD, patched, "p.yaml"), POD, "p.yaml", **_POD_RULE)
    assert _unverified(result)["status"] == "not_checked", result.verification


@_needs("checkov")
def test_a_real_fix_beside_another_resource_is_verified(tmp_path):
    source = POD + SERVICE
    patched = source.replace("privileged: true", "privileged: false")
    result = _run(tmp_path, _diff(source, patched, "p.yaml"), source, "p.yaml", **_POD_RULE)
    assert result.verification["verified"] is True, result.verification


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("# syntax=docker/dockerfile:1\nARG V=1\nFROM a:1\nRUN x \\\n  # why\n\n  && y\n", True),
        ("FROM a:1\nRUNN x\n", False),
        ("RUN x\n", False),
        ("FROM a:1\nWORKDIR\n", False),
        ("FROM a:1\nRUN <<EOF\necho\nEOF\n", None),
        ("# escape=`\nFROM a:1\n", None),
    ],
    ids=["comments-in-continuation", "unknown-instruction", "no-from", "no-argument", "heredoc", "escape"],
)
def test_the_dockerfile_check_says_only_what_it_can_tell(tmp_path, text, expected):
    path = tmp_path / "Dockerfile"
    path.write_text(text)
    assert fix_patch.parses(path) is expected
