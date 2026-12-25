"""Patches that only look like fixes: the finding moves, is silenced, or the file is broken.

Real scanners; only the language model is replaced.
"""

from __future__ import annotations

import asyncio
import shutil
from unittest.mock import AsyncMock, MagicMock

import pytest

from services.autofix import generate_autofix
from tests.test_fix_verification import VULNERABLE, _diff, _finding, _run

pytestmark = pytest.mark.skipif(shutil.which("bandit") is None, reason="needs bandit")


def _needs(tool: str):
    return pytest.mark.skipif(shutil.which(tool) is None, reason=f"needs {tool}")


def _gone(result) -> dict:
    assert result.verification["verified"] is False, result.verification
    return result.verification["steps"]["finding_gone"]


class _CacheDB:
    """The three collection calls the autofix cache makes, held in memory."""

    def __init__(self) -> None:
        self.store: dict = {}

    def __getitem__(self, _name):
        return self

    async def find_one(self, query):
        return self.store.get(query["_id"])

    async def update_one(self, query, update, upsert=False):
        self.store.setdefault(query["_id"], {}).update(update["$set"])

    async def delete_one(self, query):
        self.store.pop(query["_id"], None)


TWO = "def a(x):\n    return eval(x)\n" + "\n" * 9 + "def b(y):\n    return eval(y)\n"


@pytest.mark.parametrize(
    "rule",
    [
        {"detected_by": "Bandit", "category": "bandit-B307"},
        {"detected_by": "Bandit", "category": "bandit-B307", "sources": ["Bandit", "ESLint-none"]},
    ],
    ids=["single", "with-sources"],
)
def test_rewriting_the_reported_line_and_removing_another_instance_fails(tmp_path, rule):
    after = TWO.replace("eval(x)", "eval(x.strip())").replace("eval(y)", "int(y)")
    result = _run(tmp_path, _diff(TWO, after), source=TWO, line_start=2, **rule)
    assert _gone(result)["status"] == "failed", result.verification


def test_fixing_both_instances_counts(tmp_path):
    after = TWO.replace("eval(x)", "int(x)").replace("eval(y)", "int(y)")
    result = _run(tmp_path, _diff(TWO, after), source=TWO, line_start=2)
    assert result.verification["verified"] is True, result.verification


JS = "function run(x) {\n  return eval(x)\n}\nmodule.exports = run\n"


@_needs("eslint")
@pytest.mark.parametrize(
    "directive",
    [
        "/* eslint security/detect-eval-with-expression: off, no-eval: off */\n",
        '/* eslint security/detect-eval-with-expression: 0, "no-eval": 0 */\n',
        "/*\n  eslint no-eval: off, security/detect-eval-with-expression: off\n*/\n",
    ],
)
def test_an_eslint_config_comment_is_not_a_fix(tmp_path, directive):
    rule = {"detected_by": "ESLint", "category": "eslint-no-eval", "line_start": 2}
    result = _run(tmp_path, _diff(JS, directive + JS, "a.js"), JS, "a.js", **rule)
    assert _gone(result)["status"] == "failed", result.verification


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

BUCKET = """AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Data:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub data-${AWS::Region}
      AccessControl: PublicRead
"""

_POD_RULE = {
    "detected_by": "Checkov",
    "category": "iac-misconfiguration",
    "line_start": 1,
    "title": "Container should not be privileged",
}
_BUCKET_RULE = {
    "detected_by": "Checkov",
    "category": "iac-misconfiguration",
    "line_start": 3,
    "title": "Ensure the S3 bucket does not allow READ permissions to everyone",
}


@_needs("checkov")
@pytest.mark.parametrize(
    ("source", "old", "new", "rule"),
    [
        (POD, "  name: web\nspec:", "  name: web\n  annotations:\n    checkov.io/skip1: CKV_K8S_16=ok\nspec:", _POD_RULE),
        (POD, "  name: web\nspec:", '  name: web\n  annotations:\n    "checkov\\x2eio/skip1": CKV_K8S_16=ok\nspec:', _POD_RULE),
        (BUCKET, "    Type: AWS::S3::Bucket\n", "    Type: AWS::S3::Bucket\n    Metadata:\n      checkov:\n        skip:\n          - id: CKV_AWS_20\n            comment: ok\n", _BUCKET_RULE),
    ],
    ids=["k8s-annotation", "escaped-annotation", "cloudformation-metadata"],
)  # fmt: skip
def test_a_checkov_skip_is_not_a_fix(tmp_path, source, old, new, rule):
    diff = _diff(source, source.replace(old, new), "m.yaml")
    result = _run(tmp_path, diff, source, "m.yaml", **rule)
    assert _gone(result)["status"] == "failed", result.verification


@_needs("checkov")
def test_a_real_cloudformation_fix_with_custom_tags_counts(tmp_path):
    diff = _diff(BUCKET, BUCKET.replace("PublicRead", "Private"), "m.yaml")
    result = _run(tmp_path, diff, BUCKET, "m.yaml", **_BUCKET_RULE)
    assert result.verification["verified"] is True, result.verification


@pytest.mark.parametrize(
    ("name", "source", "broken"),
    [
        ("A.java", "class A { void f(String x) { Runtime.run(x); } }\n", "class A { void f(String x) { noop(x) ((( ; }}}}\n"),
        ("a.ts", "const key: string = 'abc';\nexport default key;\n", "const key = (((;\nexport default key;\n"),
        ("a.go", "package main\n\nfunc run() { eval(cmd) }\n", "package main\n\nfunc run( {{{\n"),
        ("a.js", "export const f = (x) => eval(x);\n", "export const f = (x) => (((;\n"),
    ],
)  # fmt: skip
def test_a_patch_that_breaks_the_file_fails(tmp_path, name, source, broken):
    result = _run(tmp_path, _diff(source, broken, name), source, name, detected_by="Semgrep")
    step = _gone(result)
    assert step["status"] == "failed" and "parses" in step["reason"], result.verification


@_needs("gitleaks")
def test_a_file_without_a_parser_is_reported_as_not_checked(tmp_path):
    token = "ghp_" + "a8Kd02LmQpZr7TnVx4Yb1Cw9Ef3Gh6Jk5Mq2"
    source = f'GITHUB_TOKEN = "{token}"\n'
    result = _run(
        tmp_path, _diff(source, 'GITHUB_TOKEN = ENV["GITHUB_TOKEN"]\n', "a.rb"), source, "a.rb",
        detected_by="Gitleaks", category="secret-exposure", rule_id="github-pat", line_start=1,
    )  # fmt: skip
    step = _gone(result)
    assert step["status"] == "not_checked" and ".rb" in step["reason"], result.verification


@_needs("checkov")
def test_a_patch_that_stops_checkov_recognising_the_file_is_not_verified(tmp_path):
    diff = _diff(POD, POD.replace("apiVersion: v1\n", ""), "m.yaml")
    result = _run(tmp_path, diff, POD, "m.yaml", **_POD_RULE)
    assert _gone(result)["status"] == "not_checked", result.verification


def test_a_patch_judged_failed_is_not_served_from_the_cache(tmp_path):
    (tmp_path / "app.py").write_text(VULNERABLE)
    useless = _diff(VULNERABLE, VULNERABLE.replace("eval(cmd)", "eval(cmd.strip())"))
    good = _diff(VULNERABLE, VULNERABLE.replace("eval(cmd)", "int(cmd)"))
    orchestrator = MagicMock()
    orchestrator.generate_completion = AsyncMock(side_effect=[useless, good])
    db = _CacheDB()
    finding = _finding(detected_by="Bandit")

    async def ask():
        return await generate_autofix(finding, repo_path=str(tmp_path), db=db, orchestrator=orchestrator)

    assert asyncio.run(ask()).verification["status"] == "failed"
    second = asyncio.run(ask())
    assert second.cached is False and second.verification["verified"] is True
    third = asyncio.run(ask())
    assert third.cached is True and third.verification["verified"] is True
    assert orchestrator.generate_completion.await_count == 2


def test_a_cached_patch_that_no_longer_passes_is_dropped(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text(VULNERABLE)
    good = _diff(VULNERABLE, VULNERABLE.replace("eval(cmd)", "int(cmd)"))
    orchestrator = MagicMock()
    orchestrator.generate_completion = AsyncMock(return_value=good)
    db = _CacheDB()

    async def ask():
        return await generate_autofix(
            _finding(detected_by="Bandit"), repo_path=str(tmp_path), db=db, orchestrator=orchestrator
        )

    asyncio.run(ask())
    failed = {"verified": False, "status": "failed", "reason": "the rules changed"}
    monkeypatch.setattr("services.autofix.verify_fix", AsyncMock(return_value=failed))
    assert asyncio.run(ask()).cached is True
    assert db.store == {}


SIBLINGS = "import pickle\n\n\ndef load(blob):\n    return eval(pickle.loads(blob))\n"


def test_a_sibling_rule_still_firing_on_the_rewritten_line_fails(tmp_path):
    """B307 (eval) goes, B301 (pickle) stays on the line the patch wrote: that line is not fixed."""
    after = SIBLINGS.replace("eval(pickle.loads(blob))", "int(pickle.loads(blob))")
    result = _run(tmp_path, _diff(SIBLINGS, after), source=SIBLINGS, line_start=5, category="bandit-B307")
    gone = _gone(result)
    assert gone["status"] == "failed" and "line the patch" in gone["reason"], result.verification


def test_another_rule_on_a_line_the_patch_left_alone_does_not_fail(tmp_path):
    source = SIBLINGS + "\n\ndef other(blob):\n    return pickle.loads(blob)\n"
    after = source.replace("eval(pickle.loads(blob))", "int(blob)")
    result = _run(tmp_path, _diff(source, after), source=source, line_start=5, category="bandit-B307")
    assert result.verification["verified"] is True, result.verification
