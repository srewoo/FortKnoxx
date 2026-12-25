"""A pull request cannot demote its findings by calling a file a test."""

from __future__ import annotations

import pytest

from services.scan_verdict import verdict
from tests.api.memdb import MemDB
from tests.pull_requests.test_scan import _run

pytestmark = pytest.mark.asyncio

CODE = "a = 1\nb = 2\nc = 3\nd = 4\n"


async def _scan(origin, repo, before: dict, after: dict):
    origin.commit(**before)
    origin.git("checkout", "-q", "-b", "feature")
    db = MemDB()
    await db.repositories.insert_one(repo)
    scan = await _run(db, repo, head_sha=origin.commit(**after))
    return db, scan


@pytest.fixture(autouse=True)
def _every_folder(monkeypatch):
    """The stand-in scanner of test_scan only looks at the top folder."""
    import pathlib

    from services.scan_pipeline import collect
    from services.scan_pipeline.spec import ScannerSpec

    async def scan(ctx):
        found = []
        for path in sorted(pathlib.Path(ctx.repo_path).rglob("*.*")):
            if ".git" in path.parts or path.suffix not in (".py", ".go"):
                continue
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if "eval(" in line:
                    found.append({"title": "Use of eval", "severity": "high", "category": "sast",
                                  "cwe": "CWE-95", "file_path": str(path), "line_start": number,
                                  "line_end": number, "detected_by": "x", "code_snippet": line})  # fmt: skip
        return found

    def install():
        monkeypatch.setattr(collect, "ALL_SCANNERS", (ScannerSpec("semgrep", None, scan),))

    return install


async def test_a_new_file_named_like_a_test_still_blocks(origin, repo, _every_folder):
    _every_folder()
    db, scan = await _scan(origin, repo, {"a": "1"}, {"tests__views_dot_py": "eval(input())\n"})
    assert not (await verdict(db, scan))["passed"]


async def test_moving_a_file_into_the_tests_folder_does_not_demote_new_lines(origin, repo, _every_folder):
    _every_folder()
    db, scan = await _scan(
        origin, repo, {"views_dot_py": CODE},
        {"views_dot_py": None, "tests__views_dot_py": CODE + "eval(input())\n"},
    )  # fmt: skip
    assert not (await verdict(db, scan))["passed"]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ({"tests__a_dot_py": CODE}, {"tests__a_dot_py": CODE + "eval(input())\n"}),
        ({"tests__a_dot_py": CODE}, {"tests__a_dot_py": None, "tests__b_dot_py": CODE + "eval(input())\n"}),
        ({"a": "1"}, {"pkg__x_test_dot_go": "eval(input())\n"}),  # Go never builds _test.go into a program
    ],
)
async def test_real_test_code_is_still_only_for_review(origin, repo, _every_folder, before, after):
    _every_folder()
    db, scan = await _scan(origin, repo, before, after)
    (found,) = db.pull_request_findings.docs
    assert found["triage_tier"] == "needs_review" and (await verdict(db, scan))["passed"]
