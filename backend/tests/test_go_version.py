"""Known problems of an old Go version count if something shows that it is in use."""

from __future__ import annotations

import pytest

from engines.triage.advisories import fold_go_stdlib
from engines.triage.go_version import build_evidence

CI = ".github/workflows/ci.yml"


@pytest.mark.parametrize(
    ("files", "is_old"),
    [
        ({}, None),
        ({"Dockerfile": "FROM golang:1.22.3-alpine AS build\n"}, True),
        ({"Dockerfile": "FROM golang:1.22.9\n"}, False),
        ({"Dockerfile": "FROM golang:1.22\n"}, False),  # the latest 1.22.x
        ({"Dockerfile": "FROM golang:1.21\n"}, True),
        ({"Dockerfile": "FROM golang:1.25.1\n", "tools/Dockerfile": "FROM golang:1.22.0\n"}, True),
        ({CI: "with:\n  go-version: '1.25.x'\n"}, False),
        ({CI: "with:\n  go-version-file: go.mod\n"}, True),
        ({CI: "with:\n  go-version-file: go.mod\n", "go.mod": "go 1.22.3\n\ntoolchain go1.25.4\n"}, False),
        ({".go-version": "1.22.3\n"}, True),
    ],
)
def test_the_build_files_decide(tmp_path, files, is_old):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    evidence = build_evidence(str(tmp_path), "1.22.3")
    assert (evidence and evidence[0]) is is_old
    std = {"category": "vulnerable-dependency", "package": "stdlib", "installed_version": "1.22.3",
           "cve": "CVE-2026-1111", "title": "t", "severity": "high"}  # fmt: skip
    [folded] = fold_go_stdlib([std], str(tmp_path))
    assert ("review_hint" in folded) is (is_old is not True)
