"""What may go into a proposed change, and how its text is made harmless."""

from __future__ import annotations

import re
import subprocess

import pytest

from services.fix_pr import branch, host, text
from services.scan_pipeline import repo_clone
from tests.fix_pr.support import DIFF, git, runs

HOSTILE = "@octocat closes #12 !5 fixes GH-9 ABC-7 <img src=x> `x` https://evil.example\n/merge ```"


@pytest.mark.parametrize("path", [
    ".github/workflows/ci.yml", ".GitHub/Workflows/ci.yml", ".github/CODEOWNERS", "CODEOWNERS",
    "docs/CODEOWNERS", ".gitlab-ci.yml", "ci/build.gitlab-ci.yml", ".gitmodules", ".gitattributes",
    ".husky/pre-commit", ".githooks/pre-push", "hooks/pre-commit", ".git/config", "Jenkinsfile",
    ".circleci/config.yml", ".fortknoxx/ignore.yml", ".pre-commit-config.yaml",
    "../outside.py", "/etc/passwd", "a/../../b.py",
])  # fmt: skip
def test_protected_paths_are_refused(path):
    diff = f"--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-a\n+b\n"
    with pytest.raises(branch.Refused):
        branch.check_patch(diff, path)


@pytest.mark.parametrize("diff", [
    "--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-a\n+b\n",
    DIFF + "--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-a\n+b\n",
    "diff --git a/a.py b/a.py\nold mode 100644\nnew mode 100755\n" + DIFF,
    "diff --git a/a.py b/a.py\nnew file mode 120000\n" + DIFF,
    "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-Subproject commit 1\n+Subproject commit 2\n"
    + "rename from a.py\nrename to b.py\n",
])  # fmt: skip
def test_only_an_edit_of_the_findings_own_file_is_accepted(diff):
    with pytest.raises(branch.Refused):
        branch.check_patch(diff, "a.py")


def test_an_ordinary_patch_is_accepted():
    branch.check_patch(DIFF, "a.py")


@runs
async def test_a_submodule_pointer_is_not_committed(tmp_path):
    git(tmp_path, "init", "-q")
    git(tmp_path, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},sub")
    git(tmp_path, "commit", "-q", "-m", "s")
    diff = (
        f"--- a/sub\n+++ b/sub\n@@ -1 +1 @@\n-Subproject commit {'1' * 40}\n+Subproject commit {'2' * 40}\n"
    )
    with pytest.raises(branch.Refused):
        await branch.commit_patch(str(tmp_path), diff, "sub", "m")


def _finding(**over):
    return {"id": "v1", "title": "Use of eval", "file_path": "a.py", "line_start": 1, "severity": "high",
            "detected_by": "Bandit", "cwe": "CWE-95", **over}  # fmt: skip


def _proposal():
    return {"base_commit": "a" * 40, "provider": "anthropic", "verification": {"status": "verified"}}


def test_the_body_says_what_was_and_was_not_checked_and_never_fixed_or_safe():
    body = text.body(_finding(), _proposal(), "a" * 40)
    assert "Bandit no longer reports" in body
    assert "tests were not run" in body
    assert "not been reviewed by a person" in body
    everything = body + text.title(_finding()) + text.commit_message(_finding())
    assert not re.search(r"\b(fixed|safe)\b", everything, re.I)


def test_a_newer_head_is_named_as_re_checked():
    assert "checked again on commit bbbbbbbbbbbb" in text.body(_finding(), _proposal(), "b" * 40)


def test_finding_text_cannot_mention_link_close_or_run_anything():
    finding = _finding(title=HOSTILE, file_path=HOSTILE, severity=HOSTILE, detected_by=HOSTILE, cwe=HOSTILE)
    proposal = _proposal() | {"provider": HOSTILE}
    body = text.body(finding, proposal, "a" * 40)
    for made in (body, text.title(finding), text.commit_message(finding)):
        assert not re.search(r"@\w|[#!]\d|\b(clos|fix(es|ed)\b|resolv)|<img|://|GH-\d|ABC-\d", made, re.I)
        assert not re.search(r"(?m)^/", made)
    assert body.count("```") == 2, "nothing of the finding can leave its code block"
    assert "\n" not in text.title(finding) and len(text.title(finding)) < 120


def test_a_secret_finding_says_the_old_value_stays_in_history():
    assert "history" in text.body(_finding(category="secret-exposure"), _proposal(), "a" * 40)


@pytest.mark.parametrize("repo,kind,api", [
    ({"url": "https://github.com/a/b.git"}, "github", "https://api.github.com"),
    ({"url": "https://ghe.example/a/b", "provider": "github"}, "github", "https://ghe.example/api/v3"),
    ({"url": "https://git.example:8443/a/b", "provider": "gitlab"}, "gitlab", "https://git.example:8443/api/v4"),
    ({"url": "https://www.ghe.example/a/b", "provider": "github"}, "github", "https://www.ghe.example/api/v3"),
    ({"url": "https://www.github.com/a/b"}, "github", "https://api.github.com"),
    ({"url": "https://gitlab.com/g/s/p"}, "gitlab", "https://gitlab.com/api/v4"),
])  # fmt: skip
def test_where_the_host_is(repo, kind, api):
    target = host.target_for(repo)
    assert (target.kind, target.api) == (kind, api)


@pytest.mark.parametrize("url", ["git@github.com:a/b.git", "http://github.com/a/b", "/srv/repo",
                                 "https://bitbucket.example/a/b"])  # fmt: skip
def test_unsupported_addresses_are_refused(url):
    with pytest.raises(host.HostError):
        host.target_for({"url": url})


@runs
async def test_the_token_is_never_on_a_command_line(monkeypatch, tmp_path):
    started: list[tuple[list[str], dict]] = []

    def record(args, **kwargs):
        started.append((args, kwargs["extra_env"]))
        return subprocess.CompletedProcess(args, 0, b"", b"")

    monkeypatch.setattr(repo_clone.scanner_proc, "run", record)
    token = "ghp_" + "commandline"
    url = "https://github.com/a/b"
    await branch.push_new(str(tmp_path), url, token, "a" * 40, "fortknoxx/proposed-1")
    await branch.remote_head(str(tmp_path), url, token, "fortknoxx/proposed-1")
    for args, env in started:
        assert token not in " ".join(args) and "--force" not in args and "-f" not in args
        assert token in env["GIT_CONFIG_KEY_0"]
