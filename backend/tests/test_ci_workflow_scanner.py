"""CI-workflow scanner: one positive and one negative fixture per rule (task 1.2)."""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path

import pytest

from scanners import ci_workflow_scanner
from scanners.ci_rules_github import scan_github_workflow
from scanners.ci_rules_gitlab_jenkins import scan_gitlab_ci, scan_jenkinsfile
from scanners.ci_workflow_scanner import CIWorkflowScanner, parse_zizmor_sarif
from utils import scanner_proc

SHA = "b4ffde65f46336ab88eb53be808477a3936bae11"


def _ids(findings):
    return [f["rule_id"] for f in findings]


GHA_CASES = [
    # (rule, vulnerable workflow, safe workflow)
    (
        "FKX-GHA-001",
        "on: issues\njobs:\n  t:\n    runs-on: x\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n",
        "on: issues\njobs:\n  t:\n    runs-on: x\n    steps:\n"
        "      - run: echo \"$TITLE\"\n        env:\n          TITLE: ${{ github.event.issue.title }}\n"
        "      - run: echo ${{ github.event.issue.number }}\n",
    ),
    (
        "FKX-GHA-002",
        f"on: pull_request_target\njobs:\n  b:\n    runs-on: x\n    steps:\n"
        f"      - uses: actions/checkout@{SHA}\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n",
        f"on: pull_request_target\njobs:\n  b:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@{SHA}\n",
    ),
    (
        "FKX-GHA-003",
        f"on:\n  workflow_run:\n    workflows: [ci]\njobs:\n  d:\n    runs-on: x\n    steps:\n"
        f"      - uses: actions/download-artifact@{SHA}\n",
        f"on:\n  workflow_run:\n    workflows: [ci]\njobs:\n  d:\n    runs-on: x\n    steps:\n"
        f"      - uses: actions/checkout@{SHA}\n",
    ),
    (
        "FKX-GHA-004",
        "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - uses: tj-actions/changed-files@v45\n",
        f"on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - uses: tj-actions/changed-files@{SHA} # v45\n"
        "      - uses: ./local-action\n",
    ),
    (
        "FKX-GHA-005",
        "on: push\npermissions: write-all\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: make\n",
        "on: push\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: make\n",
    ),
]


@pytest.mark.parametrize(("rule", "bad", "good"), GHA_CASES, ids=[c[0] for c in GHA_CASES])
def test_should_flag_github_rule_on_vulnerable_and_not_on_safe_workflow(rule, bad, good):
    assert rule in _ids(scan_github_workflow("wf.yml", bad))
    assert rule not in _ids(scan_github_workflow("wf.yml", good))


def test_should_rate_first_party_unpinned_action_lower_than_third_party():
    wf = "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n"
    assert scan_github_workflow("wf.yml", wf)[0]["severity"] == "low"


def test_should_point_injection_finding_at_the_offending_line():
    bad = GHA_CASES[0][1]
    assert scan_github_workflow("wf.yml", bad)[0]["line_start"] == 6


def test_should_ignore_unparseable_workflow():
    assert scan_github_workflow("wf.yml", "on: [unclosed\n") == []


GITLAB_CASES = [
    (
        "FKX-CI-001",
        "register:\n  script:\n    - gitlab-runner register --token " + "glrt" + "-AbCdEfGhIjKlMnOpQrStUv\n",
        "register:\n  script:\n    - gitlab-runner register --token $RUNNER_TOKEN\n",
    ),
    (
        "FKX-GLC-002",
        "variables:\n  DEPLOY_TOKEN: s3cr3t-value-123\nbuild:\n  script: [make]\n",
        "variables:\n  DEPLOY_TOKEN: $VAULT_DEPLOY_TOKEN\n  APP_NAME: my-service-name\nbuild:\n  script: [make]\n",
    ),
    (
        "FKX-GLC-003",
        "test:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n  script:\n    - echo $API_TOKEN\n",
        "test:\n  rules:\n    - if: $CI_COMMIT_BRANCH == \"main\"\n  script:\n    - echo $API_TOKEN\n"
        "mr:\n  only: [merge_requests]\n  script:\n    - curl -H \"Authorization: $API_TOKEN\" x\n",
    ),
]


@pytest.mark.parametrize(("rule", "bad", "good"), GITLAB_CASES, ids=[c[0] for c in GITLAB_CASES])
def test_should_flag_gitlab_rule_on_vulnerable_and_not_on_safe_config(rule, bad, good):
    assert rule in _ids(scan_gitlab_ci(".gitlab-ci.yml", bad))
    assert rule not in _ids(scan_gitlab_ci(".gitlab-ci.yml", good))


def test_should_flag_env_dump_in_merge_request_job():
    cfg = "dbg:\n  only: [merge_requests]\n  script:\n    - printenv\n"
    assert _ids(scan_gitlab_ci(".gitlab-ci.yml", cfg)) == ["FKX-GLC-003"]


JENKINS_CASES = [
    (
        "FKX-JNK-001",
        "withCredentials([string(credentialsId: 'x', variable: 'API_TOKEN')]) {\n"
        "  sh \"curl -H 'Authorization: ${API_TOKEN}' https://x\"\n}\n",
        "withCredentials([string(credentialsId: 'x', variable: 'API_TOKEN')]) {\n"
        "  sh 'curl -H \"Authorization: $API_TOKEN\" https://x'\n}\n",
    ),
    (
        "FKX-JNK-002",
        "stage('b') { steps { sh \"git checkout ${env.CHANGE_BRANCH}\" } }\n",
        "stage('b') { steps { sh 'git checkout \"$CHANGE_BRANCH\"' } }\n",
    ),
]


@pytest.mark.parametrize(("rule", "bad", "good"), JENKINS_CASES, ids=[c[0] for c in JENKINS_CASES])
def test_should_flag_jenkins_rule_on_vulnerable_and_not_on_safe_pipeline(rule, bad, good):
    assert rule in _ids(scan_jenkinsfile("Jenkinsfile", bad))
    assert rule not in _ids(scan_jenkinsfile("Jenkinsfile", good))


def test_should_flag_triple_quoted_groovy_interpolation():
    text = 'sh """\n  deploy --title ${CHANGE_TITLE}\n"""\n'
    assert _ids(scan_jenkinsfile("Jenkinsfile", text)) == ["FKX-JNK-002"]


def _repo(tmp_path: Path) -> Path:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(GHA_CASES[3][1])
    (tmp_path / ".gitlab-ci.yml").write_text(GITLAB_CASES[1][1])
    (tmp_path / "ci").mkdir()
    (tmp_path / "ci" / "Jenkinsfile").write_text(JENKINS_CASES[1][1])
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "Jenkinsfile").write_text(JENKINS_CASES[1][1])
    return tmp_path


def test_should_use_builtin_rules_for_all_systems_without_zizmor(monkeypatch, tmp_path):
    monkeypatch.setattr(ci_workflow_scanner.shutil, "which", lambda _name: None)
    findings = asyncio.run(CIWorkflowScanner().scan(str(_repo(tmp_path))))
    by_file = {(f["file_path"], f["rule_id"]) for f in findings}
    assert by_file == {
        (".github/workflows/ci.yml", "FKX-GHA-004"),
        (".gitlab-ci.yml", "FKX-GLC-002"),
        ("ci/Jenkinsfile", "FKX-JNK-002"),
    }


def test_should_return_nothing_for_repo_without_ci_files(tmp_path):
    assert asyncio.run(CIWorkflowScanner().scan(str(tmp_path))) == []


def test_should_prefer_zizmor_for_github_and_keep_builtin_for_others(monkeypatch, tmp_path):
    repo = _repo(tmp_path)
    sarif = {"runs": [{"results": [{
        "ruleId": "unpinned-uses", "level": "error", "message": {"text": "unpinned action"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/ci.yml"},
                                            "region": {"startLine": 6}}}],
    }]}]}
    calls = []

    def fake_run(cmd, **_kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(sarif), stderr="")

    monkeypatch.setattr(ci_workflow_scanner.shutil, "which", lambda _name: "/usr/bin/zizmor")
    monkeypatch.setattr(scanner_proc, "run", fake_run)
    findings = asyncio.run(CIWorkflowScanner().scan(str(repo)))

    assert "--offline" in calls[0]
    rules = {(f["detected_by"], f["rule_id"]) for f in findings}
    assert ("zizmor", "unpinned-uses") in rules
    assert ("ci_workflow_scanner", "FKX-GHA-004") not in rules  # no double report
    assert ("ci_workflow_scanner", "FKX-GLC-002") in rules


def test_should_map_sarif_levels_and_relative_paths(tmp_path):
    sarif = {"runs": [{"results": [{
        "ruleId": "template-injection", "level": "note", "message": {"text": "m"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": str(tmp_path / "a.yml")},
                                            "region": {"startLine": 3}}}],
    }]}]}
    (finding,) = parse_zizmor_sarif(sarif, str(tmp_path))
    assert (finding["file_path"], finding["line_start"], finding["severity"]) == ("a.yml", 3, "low")
