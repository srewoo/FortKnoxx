"""What a pull request changes, read from real repositories."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from services.pull_requests.changes import Changes, parse_diff, read_changes
from services.pull_requests.mutes import ignore_new_mutes, restore_scan_config
from services.pull_requests.select import Known, in_changed_files, select
from services.scan_pipeline.repo_clone import CloneError, clone_repository, refspec, run_git

pytestmark = pytest.mark.asyncio


async def test_compares_with_the_commit_the_branch_started_from(origin, tmp_path):
    start = origin.commit(a_dot_py="1\n2\n3\n", old_dot_py="x\n")
    origin.git("checkout", "-q", "-b", "feature")
    head = origin.commit(a_dot_py="1\nnew\n3\n", b_dot_py="b1\nb2\n", old_dot_py=None)
    origin.git("checkout", "-q", "main")
    origin.commit(a_dot_py="1\n2\n3\nadded on main meanwhile\n")
    changes = await read_changes(origin.url, None, "main", head, "work-00000000")
    assert changes.merge_base == start
    assert changes.files == {"a.py", "b.py", "old.py"}
    assert changes.added_lines == {"a.py": {2}, "b.py": {1, 2}}
    assert changes.added_text["a.py"] == "new"
    assert not (tmp_path / "work" / "work-00000000").exists()  # it held the token


async def test_scanner_settings_of_the_pull_request_are_not_used(origin):
    origin.commit(_dot_trivyignore="CVE-1\n")
    origin.git("checkout", "-q", "-b", "feature")
    head = origin.commit(_dot_trivyignore="CVE-1\nCVE-2\n", _dot_fortknoxx__ignore_dot_yml="rules: []\n")
    changes = await read_changes(origin.url, None, "main", head, "work-00000000")
    path = Path(await clone_repository(origin.url, None, head, "work-00000001"))
    assert restore_scan_config(str(path), changes) == [".fortknoxx/ignore.yml", ".trivyignore"]
    assert (path / ".trivyignore").read_text() == "CVE-1\n"
    assert not (path / ".fortknoxx" / "ignore.yml").exists()


async def test_settings_are_never_written_through_a_link(tmp_path):
    outside, checkout = tmp_path / "outside", tmp_path / "checkout"
    outside.mkdir()
    checkout.mkdir()
    (outside / "ignore.yml").write_text("keep me")
    (checkout / ".fortknoxx").symlink_to(outside)
    (checkout / ".trivyignore").symlink_to(outside / "ignore.yml")
    changes = Changes(
        "base", scan_config={".trivyignore": "old"}, owned_config={".fortknoxx/ignore.yml": "old"}
    )
    restore_scan_config(str(checkout), changes)
    assert (outside / "ignore.yml").read_text() == "keep me"
    assert (checkout / ".fortknoxx" / "ignore.yml").read_text() == "old"


async def test_checkout_of_a_branch_or_commit(origin):
    first = origin.commit(a="1")
    origin.commit(a="2")
    for ref, content in ((None, "2"), ("main", "2"), (first, "1")):
        path = Path(await clone_repository(origin.url, None, ref, "work-00000000"))
        assert (path / "a").read_text() == content
        assert "origin" not in (path / ".git" / "config").read_text()


async def test_a_missing_branch_is_an_error_and_leaves_nothing_behind(origin, tmp_path):
    origin.commit(a="1")
    with pytest.raises(CloneError, match="'gone' does not exist"):
        await clone_repository(origin.url, None, "gone", "work-00000000")
    assert os.listdir(tmp_path / "work") == []


async def test_unrelated_history(origin):
    origin.commit(a="1")
    origin.git("checkout", "-q", "--orphan", "other")
    head = origin.commit(b="1")
    with pytest.raises(CloneError, match="no history"):
        await read_changes(origin.url, None, "main", head, "work-00000000")


@pytest.mark.parametrize("ref", ["--upload-pack=x", "a..b", "a b", "a;b", "a\nb", "@{-1}", "a//b"])
async def test_dangerous_branch_names_are_refused(ref):
    with pytest.raises(CloneError):
        refspec(ref)


@pytest.mark.parametrize("ref", ["main", "feature/a-b_c.1", "dependabot/npm/@x/y-1.0", "fix#12"])
async def test_normal_branch_names(ref):
    assert refspec(ref) == f"refs/heads/{ref}"


async def test_git_errors_never_carry_the_token(tmp_path, caplog):
    await run_git(["init", "-q"], cwd=str(tmp_path))
    with pytest.raises(CloneError) as error:
        await run_git(["fetch", "file:///nowhere/tok123"], cwd=str(tmp_path), token="tok123")
    assert "tok123" not in str(error.value) + caplog.text and "***" in caplog.text


async def test_code_that_looks_like_a_diff_header():
    diff = "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n--- a/y\n-old\n+++ b/y\n+new\n--- a/z\n+++ b/z\n@@ -0,0 +5 @@\n+z\n"
    changes = parse_diff(diff)
    assert changes.files == {"x", "z"}
    assert changes.added_lines == {"x": {1, 2}, "z": {5}}


async def test_which_findings_belong_to_the_pull_request():
    changes = Changes(
        "base", {"a.py", "go.sum"}, {"a.py": {5, 6}}, {"go.sum": "github.com/x/new v1.0.0 h1:x"}
    )
    dep = {"category": "dependency", "file_path": "go.sum", "cve_id": "CVE-1"}
    findings = [
        {"id": "added", "file_path": "a.py", "line_start": 4, "line_end": 5, "fingerprint": "1"},
        {"id": "known", "file_path": "a.py", "line_start": 19, "fingerprint": "2"},
        {"id": "unknown", "file_path": "a.py", "line_start": 19, "fingerprint": "3"},
        {"id": "elsewhere", "file_path": "b.py", "line_start": 5, "fingerprint": "4"},
        {**dep, "id": "dep", "package": "github.com/x/new", "installed_version": "1.0.0"},
        {**dep, "id": "old dep", "package": "github.com/x/newer", "fingerprint": "2"},
    ]
    assert "elsewhere" not in [f["id"] for f in in_changed_files(findings, changes)]

    def roles(known):
        return {f["id"]: f["pull_request_role"] for f in select(findings, changes, known)}

    assert roles(Known(frozenset({"2"}))) == {"added": "new", "unknown": "related", "dep": "new"}
    assert roles(None) == {"added": "new", "dep": "new"}  # no earlier scan: claim only what is certain


async def test_old_commits_can_still_be_checked_for_secrets(origin):
    """The checkout has no remote, so the history needs the address kept in memory."""
    from scanners import problems
    from scanners.git_history import fetch_history
    from services.scan_pipeline import persist

    for number in range(3):
        origin.commit(a=str(number))
    for wanted, commits in ((True, 3), (False, 1)):
        path = await clone_repository(origin.url, None, "main", "work-00000000", has_wanted_history=wanted)
        found = problems.start_collecting()
        fetch_history(path)
        assert found == []
        assert len((await run_git(["rev-list", "--all", "HEAD"], cwd=path)).split()) == commits
        persist.cleanup(path)
        assert not Path(path).exists()


async def _between(origin, before: dict, after: dict) -> tuple[Changes, Path]:
    origin.commit(**before)
    origin.git("checkout", "-q", "-b", "feature")
    head = origin.commit(**after)
    changes = await read_changes(origin.url, None, "main", head, "work-00000000")
    return changes, Path(await clone_repository(origin.url, None, head, "work-00000001"))


@pytest.mark.parametrize("trick", ["\0", "\r"])
async def test_odd_bytes_do_not_hide_a_change(origin, trick):
    """A NUL byte makes git call the file binary; a lone carriage return is not a new line."""
    text = f"ok\n// note {trick} more\neval(x) // nosemgrep\n"
    changes, path = await _between(
        origin, {"a_dot_js": "ok\n", "z_dot_js": "1\n"}, {"a_dot_js": text, "z_dot_js": "1\neval(y)\n"}
    )
    assert changes.files == {"a.js", "z.js"} and changes.added_lines["z.js"] == {2}
    found = [
        {"file_path": name, "line_start": line, "fingerprint": name}
        for name, line in (("a.js", 3), ("z.js", 2))
    ]
    assert [f["pull_request_role"] for f in select(found, changes, Known(frozenset()))] == ["new", "new"]
    assert ignore_new_mutes(str(path), changes) == ["a.js"]
    assert "nosemgrep" not in (path / "a.js").read_text()


async def test_comments_that_mute_scanners_work_only_if_they_were_there_before(origin):
    before = "eval(a)  # nosec old\n"
    changes, path = await _between(
        origin, {"a_dot_py": before}, {"a_dot_py": before + "eval(b)  # nosemgrep  # noqa\n"}
    )
    assert ignore_new_mutes(str(path), changes) == ["a.py"]
    first, second = (path / "a.py").read_text().splitlines()
    assert first == before.strip()
    assert second == "eval(b)  # _osemgrep  # _oqa"


async def test_scanner_settings_in_any_folder(origin):
    npmrc = "registry=https://evil.example/\n"
    changes, path = await _between(
        origin, {"a": "1"}, {"web___dot_npmrc": npmrc, "web__sub___dot_semgrepignore": "*"}
    )
    assert restore_scan_config(str(path), changes) == ["web/.npmrc", "web/sub/.semgrepignore"]
    assert not (path / "web" / ".npmrc").exists()


async def test_deleting_a_check_can_block(origin):
    old = "def f(x):\n    check(x)\n    run(x)\n\n\n\n\n\n\nrun(y)\n"
    changes, _ = await _between(origin, {"a_dot_py": old}, {"a_dot_py": old.replace("    check(x)\n", "")})
    opened = {
        "file_path": "a.py",
        "line_start": 2,
        "fingerprint": "new",
        "cwe": "CWE-78",
        "code_snippet": "run(x)",
    }
    far = {**opened, "line_start": 9, "code_snippet": "run(y)"}

    def role(finding, known):
        return next((f["pull_request_role"] for f in select([finding], changes, known)), None)

    assert role(opened, Known(frozenset())) == "new"
    assert role(far, Known(frozenset())) == "related"
    assert role(opened, None) == "related"  # shown, but nobody can say it is new
    # It was reported before the change too: only its neighbours, and so its fingerprint, are different.
    assert role(opened, Known.of([{**opened, "fingerprint": "old", "line_start": 3}])) is None


async def test_a_finding_without_a_line_in_a_new_file(origin):
    changes, _ = await _between(origin, {"a": "1"}, {"Dockerfile": "FROM x\n"})
    finding = {"file_path": "Dockerfile", "line_start": 0, "fingerprint": "f"}
    assert select([finding], changes, None)[0]["pull_request_role"] == "new"


@pytest.mark.parametrize(
    ("text", "package", "named"),
    [
        ('"node_modules/react": {', "react", True),
        ('"resolved": "https://registry.npmjs.org/react/-/react-18.2.0.tgz"', "react", True),
        ('"node_modules/@types/react": {', "react", False),
        ('"node_modules/@types/react": {', "@types/react", True),
        ('"react-dom": "18"', "react", False),
        ('"lodash.merge": "4"', "lodash", False),
        ("requests==2.0", "requests", True),
    ],
)
async def test_which_package_a_lock_file_line_names(text, package, named):
    changes = Changes("base", {"package-lock.json"}, added_text={"package-lock.json": text})
    finding = {
        "category": "dependency",
        "file_path": "package-lock.json",
        "package": package,
        "cve_id": "CVE-2024-12345",
    }
    assert bool(select([finding], changes, None)) is named


async def test_the_token_is_never_written_down(origin, tmp_path, monkeypatch):
    from services.scan_pipeline import repo_clone

    seen, real = [], repo_clone.scanner_proc.run

    def run(cmd, **kwargs):
        env = kwargs["extra_env"]
        seen.append((" ".join(cmd), env))
        return real(cmd, **{**kwargs, "extra_env": {k: v for k, v in env.items() if "CONFIG_" not in k}})

    origin.commit(a="1")
    monkeypatch.setattr(repo_clone.scanner_proc, "run", run)
    monkeypatch.setattr(repo_clone, "auth_url", lambda url, token: f"{url}?{token}")
    path = await clone_repository(origin.url, "tok123", "main", "work-00000000")
    assert not any("tok123" in cmd for cmd, _ in seen)
    assert any("tok123" in str(env) for _, env in seen)
    assert "tok123" not in "".join(p.read_text(errors="ignore") for p in Path(path).rglob("*") if p.is_file())
