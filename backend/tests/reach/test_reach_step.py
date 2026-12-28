"""The scan step: switches, limits, records, and that nothing is ever hidden or demoted."""

from __future__ import annotations

import asyncio
import copy
import json
import threading

import pytest

from engines.triage import reach
from engines.triage.advisories import merge_dependencies
from engines.triage.evidence_level import MATCHED, TRACED, evidence_level
from engines.triage.reach.manifests import ecosystem
from scanners.osv_scanner import _named_functions
from services.contextual_risk import score_with_context
from services.scan_pipeline import reach as step
from services.scan_pipeline.refine import _reachability

from .support import checkout, dep

FILES = {
    "requirements.txt": "PyYAML==5.3\nrequests==2.0\n",
    "package.json": json.dumps({"dependencies": {"lodash": "4", "left-pad": "1"}}),
    "app/main.py": "import yaml\n",
    "web/index.js": 'import _ from "lodash";\n',
}


def _findings():
    return [
        dep("PyYAML", "requirements.txt"),
        dep("requests", "requirements.txt"),
        dep("lodash", "package-lock.json"),
        dep("left-pad", "package-lock.json"),
        {"title": "SQL injection", "file_path": "app/main.py", "severity": "high", "category": "injection"},
        dep("x.io/a", "go.mod"),
    ]


def _run(findings, root):
    return asyncio.run(_reachability(findings, root))


def test_should_answer_python_and_npm_findings_and_leave_the_rest_alone(tmp_path):
    findings = _findings()

    stats = _run(findings, checkout(tmp_path, FILES))

    assert [f.get("reachability", {}).get("status") for f in findings] == [
        "reachable", "not_found", "reachable", "not_found", None, None,
    ]  # fmt: skip
    assert stats["python"] == {
        "status": "complete",
        "reachable": 1,
        "not_found": 1,
        "unknown": 0,
        "files": 1,
        "unread": 0,
    }
    assert stats["javascript"]["reachable"] == 1 and stats["javascript"]["not_found"] == 1


def test_should_change_nothing_but_the_two_reachability_fields(tmp_path):
    findings = _findings()
    before = copy.deepcopy(findings)

    _run(findings, checkout(tmp_path, FILES))

    for old, new in zip(before, findings, strict=True):
        assert {k: v for k, v in new.items() if k not in ("reachability", "reachable")} == old
        assert new.get("reachable") is not False  # "not found" must never read as "not called"


@pytest.mark.parametrize("switch", ["FORTKNOXX_REACHABILITY", "FORTKNOXX_IMPORT_REACHABILITY"])
def test_should_do_nothing_when_switched_off(tmp_path, monkeypatch, switch):
    monkeypatch.setenv(switch, "0")
    findings = _findings()[:4]

    assert _run(findings, checkout(tmp_path, FILES)) == {}
    assert all("reachability" not in f for f in findings)


def test_should_record_a_failure_and_leave_findings_alone_when_the_analysis_runs_out_of_time(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(step, "IMPORT_TIMEOUT_S", 0.05)
    release = threading.Event()
    monkeypatch.setattr(reach, "apply_import_reachability", lambda findings, root: release.wait(5) and {})
    findings = _findings()[:2]

    stats = _run(findings, checkout(tmp_path, FILES))
    release.set()

    assert stats == {"imports": {"status": "failed", "reason": "timed out"}}
    assert all("reachability" not in f for f in findings)


def test_should_say_unknown_for_every_finding_when_reading_the_code_fails(tmp_path, monkeypatch):
    def boom(root, walk):
        raise RuntimeError("no")

    monkeypatch.setattr("engines.triage.reach.apply.scan_python", boom)
    findings = _findings()[:2]

    stats = _run(findings, checkout(tmp_path, FILES))

    assert stats["python"]["status"] == "failed" and stats["python"]["unknown"] == 2
    assert [f["reachability"]["status"] for f in findings] == ["unknown", "unknown"]


def test_should_record_a_partial_analysis_when_a_file_could_not_be_read(tmp_path):
    files = {**FILES, "app/bad.py": "def broken(:\n"}

    stats = _run(_findings()[:2], checkout(tmp_path, files))

    assert stats["python"]["status"] == "partial" and stats["python"]["unread"] == 1


def test_should_stop_reading_at_the_file_limit_and_say_so(tmp_path, monkeypatch):
    monkeypatch.setattr("engines.triage.reach.files.MAX_FILES", 1)
    files = {**FILES, "app/a.py": "import os\n", "app/b.py": "import os\n"}
    findings = [dep("requests", "requirements.txt")]

    stats = _run(findings, checkout(tmp_path, files))

    assert stats["python"]["status"] == "partial" and stats["python"]["reason"] == "too large"
    assert findings[0]["reachability"]["status"] == "unknown"


def test_should_not_follow_a_link_out_of_the_checkout(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("import requests\n")
    root = tmp_path / "repo"
    checkout(root, FILES)
    (root / "app" / "link.py").symlink_to(outside)
    findings = [dep("requests", "requirements.txt")]

    _run(findings, str(root))

    assert findings[0]["reachability"]["status"] == "not_found"


@pytest.mark.parametrize(
    ("finding", "language"),
    [
        (dep("a", "requirements.txt"), "python"),
        (dep("a", "services/api/requirements-dev.txt"), "python"),
        (dep("a", "poetry.lock"), "python"),
        (dep("a", "x", ecosystem="PyPI"), "python"),
        (dep("a", "x", package_info={"purl": "pkg:pypi/a@1"}), "python"),
        (dep("a", "x", package_info={"type": "python"}), "python"),
        (dep("a", "web/yarn.lock"), "javascript"),
        (dep("a", "pnpm-lock.yaml"), "javascript"),
        (dep("a", "x", ecosystem="npm"), "javascript"),
        (dep("a", "x", package_info={"purl": "pkg:npm/a@1"}), "javascript"),
        (dep("a", "go.mod"), None),
        (dep("a", "pom.xml"), None),
        (dep("a", "Cargo.lock"), None),
    ],
)
def test_should_tell_which_language_a_dependency_belongs_to(finding, language):
    assert ecosystem(finding) == language


def test_should_read_the_functions_an_advisory_names_in_the_shape_the_osv_database_uses():
    record = {  # PYSEC-2026-4403, as published
        "affected": [
            {"package": {"name": "orjson", "ecosystem": "PyPI"},
             "ecosystem_specific": {"imports": [{"attribute": "loads", "modules": ["orjson"]}]}},
            {"package": {"name": "other"}, "ecosystem_specific": {"imports": [{"attribute": "x", "modules": ["other"]}]}},
        ]
    }  # fmt: skip

    assert _named_functions(record, "orjson") == {
        "vulnerable_modules": ["orjson"],
        "vulnerable_symbols": ["orjson.loads"],
    }
    assert _named_functions({"affected": [{"package": {"name": "orjson"}}]}, "orjson") == {}
    assert (
        _named_functions(
            {"affected": [{"package": {"name": "orjson"}, "ecosystem_specific": {"imports": ["x", {}]}}]},
            "orjson",
        )
        == {}
    )


def test_should_keep_named_functions_and_the_ecosystem_when_scanners_reports_are_merged():
    long = {
        **dep("orjson", "requirements.txt", title="orjson: crash"),
        "description": "a much longer description",
    }
    osv = {
        **dep("orjson", "requirements.txt", title="x"),
        "vulnerable_symbols": ["orjson.loads"],
        "ecosystem": "PyPI",
    }

    (merged,) = merge_dependencies([long, osv])

    assert merged["vulnerable_symbols"] == ["orjson.loads"] and merged["ecosystem"] == "PyPI"


def test_should_rank_by_the_answer_without_claiming_a_trace(tmp_path):
    def exploitability(finding):
        return score_with_context(finding, {}, epss=None, kev=False)[1]["factors"]["exploitability"]

    imported = {"severity": "high", "reachability": {"status": "reachable", "basis": "import"}}
    missing = {"severity": "high", "reachability": {"status": "not_found"}}

    assert exploitability(imported) > exploitability({"severity": "high"}) > exploitability(missing)
    assert exploitability(missing) > exploitability(
        {"severity": "high", "reachable": False}
    )  # softer than Go's "not called"
    assert evidence_level(imported) == MATCHED and evidence_level({**imported, "reachable": True}) == TRACED
