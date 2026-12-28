"""Secrets in old commits, against real Git repositories."""

from __future__ import annotations

import subprocess

import pytest

from engines.triage.secret_tier import grade_secrets
from scanners import problems
from scanners.git_history import fetch_history, merge_copies, place
from utils import scanner_proc

SECRET = "q7Zp9Lk2" + "Vx4Rt8Wm1Nc6"


def _git(cwd, *args):
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    return subprocess.run(
        ["git", *identity, *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout


@pytest.fixture
def clone(tmp_path, remote_on_disk):
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q")
    for number in range(3):
        (origin / "a.txt").write_text(str(number))
        _git(origin, "add", ".")
        _git(origin, "commit", "-qm", str(number))
    _git(tmp_path, "clone", "-q", "--depth", "1", f"file://{origin}", "clone")
    return tmp_path / "clone"


def _count(repo):
    return int(_git(repo, "rev-list", "--count", "HEAD"))


def _finding(path="a.py", **extra):
    base = {
        "file_path": path,
        "title": "Secret",
        "description": "d",
        "code_snippet": "q7Z***",
        "line_start": 9,
    }
    return {**base, "line_end": 9, "verified": False, **extra}


def _place(tmp_path, *findings, secret=SECRET):
    return merge_copies([place(f, secret, "c0ffee" * 7, str(tmp_path)) for f in findings])


def test_a_shallow_clone_gets_its_history(clone):
    assert _count(clone) == 1
    found = problems.start_collecting()
    fetch_history(str(clone))
    assert _count(clone) == 3 and found == []


def test_a_failed_download_is_reported_without_the_token(clone, monkeypatch):
    def run(cmd, **_):
        if "rev-parse" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "true\n", "")
        return subprocess.CompletedProcess(
            cmd, 128, "", f"fatal: https://user:{SECRET}@git.corp/a.git not found"
        )

    monkeypatch.setattr(scanner_proc, "run", run)
    found = problems.start_collecting()
    fetch_history(str(clone))
    assert len(found) == 1 and "history was not checked" in found[0] and SECRET not in found[0]


def test_a_secret_still_in_the_code_gets_its_line_of_today(tmp_path):
    (tmp_path / "a.py").write_text(f"x = 1\n\nkey = '{SECRET}'\n")
    [found] = _place(tmp_path, _finding())
    assert (found["line_start"], found.get("in_history")) == (3, None)


def test_a_deleted_secret_is_reported_once_as_history(tmp_path):
    [found] = _place(tmp_path, _finding("a.py"), _finding("b.py"))
    assert found["in_history"] and found["line_start"] == 0
    assert "Also in b.py" in found["description"] and "Git history" in found["title"]
    assert SECRET not in str(found) and "_hash" not in found


def test_a_secret_that_moved_to_another_file_is_not_called_deleted(tmp_path):
    (tmp_path / "new.py").write_text(f"key = '{SECRET}'\n")
    [found] = _place(tmp_path, _finding("old.py"), _finding("new.py"))
    assert found["file_path"] == "new.py" and "in_history" not in found


def _reasons(found):
    return [f.get("suppressed_reason") for f in found]


def test_checksums_and_dummies_in_the_history_are_suppressed_with_a_reason(tmp_path):
    assert _reasons(_place(tmp_path, _finding("go.sum"), _finding("web/yarn.lock"))) == [
        "a checksum in a lock file"
    ]
    assert "placeholder" in _reasons(_place(tmp_path, _finding(), secret="your-api-key"))[0]


@pytest.mark.parametrize(
    ("finding", "secret"),
    [
        (_finding("go.sum", verified=True), SECRET),
        (_finding(verified=True), "your-api-key"),
        (_finding(verification_failed=True), "your-api-key"),  # nobody could ask the provider
        (_finding("yarn.lock"), "https://ci:" + SECRET + "@npm.corp.io"),
        (_finding("yarn.lock"), "ghp_" + SECRET * 2),
        (_finding("deploy.lock"), SECRET),  # no package manager writes this
    ],
)
def test_what_may_be_a_key_is_never_suppressed(tmp_path, finding, secret):
    assert _reasons(_place(tmp_path, finding, secret=secret)) == [None]


def test_a_copy_outside_the_lock_file_counts(tmp_path):
    [found] = _place(tmp_path, _finding("yarn.lock"), _finding("config.py"))
    assert found["file_path"] == "config.py" and "suppressed_reason" not in found


@pytest.mark.parametrize(
    ("secret", "extra", "severity", "is_review"),
    [
        ("-----BEGIN RSA PRIVATE" + " KEY-----\nabc", {}, "critical", False),
        ("ghp_" + SECRET * 2, {"verification_failed": True}, "high", False),
        ("ghp_" + SECRET * 2, {}, "medium", True),  # the provider rejected it
        (SECRET, {"verification_failed": True}, "medium", True),
    ],
)
def test_the_format_of_an_old_key_survives_redaction(tmp_path, secret, extra, severity, is_review):
    [found] = _place(tmp_path, _finding(cwe="CWE-798", detected_by="TruffleHog", **extra), secret=secret)
    grade_secrets([found], str(tmp_path))
    assert (found["severity"], "review_hint" in found) == (severity, is_review)
