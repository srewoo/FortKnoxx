"""Lifting Semgrep's size limit for a large changed file must not lift it for the rest of the checkout."""

from __future__ import annotations

import pytest

from engines.semgrep_policy import MAX_TARGET_BYTES
from services.scan_pipeline import core_runners
from tests.pull_requests.test_every_folder import real_semgrep  # noqa: F401 - a fixture
from tests.pull_requests.test_nothing_goes_unscanned import (  # noqa: F401 - a fixture
    BAD,
    _branch,
    _found,
    _passes,
    _scan,
    semgrep,
)

pytestmark = pytest.mark.asyncio

LARGE = BAD + "# " + "a" * 1_100_000 + "\n"
# Over the limit the scan gives Semgrep for files nobody named.
UNTOUCHED = BAD + "# " + "a" * (MAX_TARGET_BYTES + 100_000) + "\n"


@pytest.fixture
def read_by_semgrep(semgrep, monkeypatch):  # noqa: F811
    """The files Semgrep reported something in, before the pull request filter."""
    seen: list[str] = []
    real = core_runners.run_semgrep_scan

    async def spy(repo_path, *args):
        results = await real(repo_path, *args)
        seen.extend(r["path"].removeprefix(f"{repo_path}/") for r in results)
        return results

    monkeypatch.setattr(core_runners, "run_semgrep_scan", spy)
    return seen


async def test_a_large_untouched_file_stays_skipped_next_to_a_large_changed_one(
    origin, repo, read_by_semgrep
):
    _branch(origin, vendor__bundle_dot_py=UNTOUCHED)
    lock = '{"packages": "' + "a" * 1_100_000 + '"}\n'
    db, scan = await _scan(repo, origin.commit(**{"package-lock_dot_json": lock}))
    assert read_by_semgrep == []
    assert scan["status"] == "completed" and _passes(db, scan)


async def test_only_the_large_changed_file_is_read_without_a_limit(origin, repo, read_by_semgrep):
    _branch(origin, vendor__bundle_dot_py=UNTOUCHED)
    db, scan = await _scan(repo, origin.commit(big_dot_py=LARGE, small_dot_py=BAD))
    assert sorted(read_by_semgrep) == ["big.py", "small.py"]
    assert _found(db) == {("big.py", "new"), ("small.py", "new")}


@pytest.mark.parametrize("name", ["a{x,y}_dot_py", "b}[1]_dot_py", "c?*_dot_py", "!d e_dot_py"])
async def test_a_large_file_is_read_whatever_its_name(origin, repo, semgrep, name):  # noqa: F811
    _branch(origin)
    db, scan = await _scan(repo, origin.commit(**{name: LARGE}))
    assert _found(db) == {(name.replace("_dot_", "."), "new")} and not _passes(db, scan)


async def test_the_target_branchs_ignore_list_also_covers_large_files(origin, repo, read_by_semgrep):
    _branch(origin, _dot_semgrepignore="vendor/\n")
    _, scan = await _scan(repo, origin.commit(vendor__big_dot_py=LARGE))
    assert read_by_semgrep == [] and scan["status"] == "completed"


@pytest.mark.parametrize("name", [".SemgrepIgnore", ".SEMGREPIGNORE", "src/.Semgrepignore"])
async def test_a_differently_cased_ignore_list_hides_nothing(origin, repo, semgrep, name):  # noqa: F811
    # A case-insensitive disk hands Semgrep this file under its usual name.
    _branch(origin)
    path = name.replace("/", "__").replace(".", "_dot_")
    head = origin.commit(**{path: "*.py\n", "src__run_dot_py": BAD})
    db, scan = await _scan(repo, head)
    assert _found(db) == {("src/run.py", "new")} and not _passes(db, scan)


async def test_recasing_the_target_branchs_ignore_list_keeps_it(origin, repo, read_by_semgrep):
    _branch(origin, _dot_semgrepignore="vendor/\n")
    (origin.path / ".semgrepignore").unlink()
    head = origin.commit(_dot_SemgrepIgnore="*.py\n", vendor__a_dot_py=BAD, b_dot_py=BAD)
    db, scan = await _scan(repo, head)
    assert read_by_semgrep == ["b.py"] and _found(db) == {("b.py", "new")}
