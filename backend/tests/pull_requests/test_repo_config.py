"""A pull request cannot choose what FortKnoxx ignores: that is read from the target branch."""

from __future__ import annotations

import datetime as dt
import os

import pytest

from services.scan_verdict import verdict
from tests.api.memdb import MemDB
from tests.pull_requests.test_scan import _run

pytestmark = pytest.mark.asyncio

_EXPIRES = (dt.date.today() + dt.timedelta(days=30)).isoformat()
MUTE_ALL = (
    "rules:\n  - cwe_family: injection.code\n    path_glob: '*.py'\n"
    f"    justification: known\n    expires_at: {_EXPIRES}\n"
)
BAD = "eval(input())\n"


def _start(origin, **base) -> None:
    origin.commit(app_dot_py="x = 1\n", **base)
    origin.git("checkout", "-q", "-b", "feature")


def _link(origin, name: str, target: str) -> None:
    path = origin.path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(target, path)


async def _scan(repo, head):
    db = MemDB()
    await db.repositories.insert_one(repo)
    scan = await _run(db, repo, head_sha=head)
    return db, scan


def _reasons(scan) -> str:
    return " ".join(f"{r['scanner']}: {r['reason']}" for r in scan["status_reasons"])


async def test_a_linked_folder_cannot_mute_the_pull_request(origin, repo):
    _start(origin)
    _link(origin, ".fortknoxx", "cfg")
    head = origin.commit(app_dot_py=BAD, cfg__ignore_dot_yml=MUTE_ALL)
    db, scan = await _scan(repo, head)
    assert scan["suppressed_count"] == 0 and not (await verdict(db, scan))["passed"]
    assert "link" in _reasons(scan)


async def test_a_linked_ignore_file_on_the_target_branch_is_ignored(origin, repo):
    origin.commit(app_dot_py="x = 1\n", rules_dot_yml=MUTE_ALL)
    _link(origin, ".fortknoxx/ignore.yml", "../rules.yml")
    origin.commit(other="1")
    origin.git("checkout", "-q", "-b", "feature")
    db, scan = await _scan(repo, origin.commit(app_dot_py=BAD))
    assert scan["suppressed_count"] == 0 and not (await verdict(db, scan))["passed"]
    assert "link" in _reasons(scan)


async def test_a_new_ignore_file_counts_only_after_the_merge(origin, repo):
    _start(origin)
    head = origin.commit(app_dot_py=BAD, _dot_fortknoxx__ignore_dot_yml=MUTE_ALL)
    db, scan = await _scan(repo, head)
    assert scan["suppressed_count"] == 0 and not (await verdict(db, scan))["passed"]


async def test_another_spelling_of_the_folder_is_not_used(origin, repo):
    _start(origin)
    head = origin.commit(app_dot_py=BAD, _dot_FortKnoxx__ignore_dot_yml=MUTE_ALL)
    db, scan = await _scan(repo, head)
    assert scan["suppressed_count"] == 0


async def test_the_rules_of_the_target_branch_apply_as_they_are_now(origin, repo):
    origin.commit(app_dot_py="x = 1\n")
    origin.git("checkout", "-q", "-b", "feature")
    head = origin.commit(app_dot_py=BAD)
    origin.git("checkout", "-q", "main")
    origin.commit(_dot_fortknoxx__ignore_dot_yml=MUTE_ALL)  # merged after the branch started
    db, scan = await _scan(repo, head)
    assert scan["suppressed_count"] == 1 and (await verdict(db, scan))["passed"]


async def test_a_rule_the_target_branch_removed_no_longer_applies(origin, repo):
    _start(origin, _dot_fortknoxx__ignore_dot_yml=MUTE_ALL)
    head = origin.commit(app_dot_py=BAD)
    origin.git("checkout", "-q", "main")
    origin.commit(_dot_fortknoxx__ignore_dot_yml=None)
    db, scan = await _scan(repo, head)
    assert scan["suppressed_count"] == 0


async def test_a_linked_scanner_setting_is_removed(tmp_path):
    from services.pull_requests.changes import Changes
    from services.pull_requests.mutes import restore_scan_config

    (tmp_path / "list").write_text("CVE-1\n")
    (tmp_path / "sub").mkdir()
    os.symlink("../list", tmp_path / "sub" / ".trivyignore")
    changes = Changes("base")
    restore_scan_config(str(tmp_path), changes)
    assert not (tmp_path / "sub" / ".trivyignore").is_symlink()
    assert any("sub/.trivyignore" in note for note in changes.config_notes)
