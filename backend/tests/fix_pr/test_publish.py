"""Branch, push and pull request against a real bare repository and an HTTP host."""

from __future__ import annotations

import logging

import pytest

from services.fix_pr import branch, proposals, publish
from services.scan_pipeline.repo_clone import CloneError
from tests.api.memdb import MemDB
from tests.fix_pr.support import DIFF, SOURCE, git, point_at, runs

TOKEN = "ghp_" + "secretsecret"
REPO = {"id": "repo-1", "url": "https://github.com/a/b", "branch": "main"}
FINDING = {"id": "v1", "repo_id": "repo-1", "title": "eval", "file_path": "a.py", "line_start": 1,
           "severity": "medium", "detected_by": "Bandit", "category": "bandit-B307"}  # fmt: skip


@pytest.fixture
def hosted(remote, fake, monkeypatch):
    point_at(monkeypatch, remote, fake)
    return remote, fake


def proposal(remote, **over):
    return {"finding_id": "v1", "repo_id": "repo-1", "patch_hash": proposals.patch_hash(DIFF), "diff": DIFF,
            "base_commit": remote.head(), "provider": "anthropic",
            "verification": {"status": "verified", "verified": True}, **over}  # fmt: skip


async def opening(db, offered, token=TOKEN, finding=FINDING):
    return await publish.open_pull_request(db, finding=finding, repo=REPO, proposal=offered, token=token)


def ours(remote):
    return [b for b in remote.branches() if b != "main"]


@runs
async def test_it_opens_a_draft_from_a_new_branch_holding_only_the_patch(hosted):
    remote, fake = hosted
    main = remote.head()
    made = await opening(MemDB(), proposal(remote))
    [name] = ours(remote)
    assert name.startswith("fortknoxx/proposed-") and made["branch"] == name
    assert made["url"] == "https://github.com/a/b/pull/1" and made["draft"] is True
    assert remote.head() == main, "the target branch is never written"
    assert git(remote.bare, "rev-parse", f"{name}~1") == main
    assert git(remote.bare, "diff", "--name-only", main, name) == "a.py"
    assert git(remote.bare, "show", f"{name}:a.py") == "int(input())"
    sent = fake.pulls[0]["sent"]
    assert (sent["base"], sent["head"], sent["draft"]) == ("main", name, True)


@runs
async def test_the_token_is_only_in_the_header_and_never_logged(hosted, caplog):
    remote, fake = hosted
    caplog.set_level(logging.DEBUG)
    db = MemDB()
    await opening(db, proposal(remote))
    assert TOKEN not in caplog.text and TOKEN not in str(db.fix_pull_requests.docs)
    assert all(TOKEN not in path for _, path, _ in fake.requests)
    assert fake.requests[-1][2]["Authorization"] == f"Bearer {TOKEN}"


@runs
async def test_asking_twice_returns_the_same_pull_request(hosted):
    remote, fake = hosted
    db = MemDB()
    first = await opening(db, proposal(remote))
    again = await opening(db, proposal(remote))
    assert again["url"] == first["url"] and len(fake.pulls) == 1
    # Even when the first record was lost: the same commit, the same branch, the same request.
    third = await opening(MemDB(), proposal(remote))
    assert third["url"] == first["url"] and len(fake.pulls) == 1


@runs
async def test_an_existing_branch_is_never_written(hosted):
    remote, fake = hosted
    db = MemDB()
    await opening(db, proposal(remote))
    [name] = ours(remote)
    git(remote.work, "push", "-q", "--delete", str(remote.bare), name)
    git(remote.work, "push", "-q", str(remote.bare), f"HEAD:refs/heads/{name}")  # someone else's content
    theirs = remote.head(name)
    with pytest.raises(publish.PublishError, match="already exists"):
        await opening(MemDB(), proposal(remote))
    assert remote.head(name) == theirs


@runs
async def test_a_refused_request_says_what_was_left_and_which_permission_then_can_be_retried(hosted):
    remote, fake = hosted
    db = MemDB()
    fake.refuse = (403, "Resource not accessible by personal access token")
    with pytest.raises(publish.PublishError) as refused:
        await opening(db, proposal(remote))
    [name] = ours(remote)
    message = str(refused.value)
    assert name in message and "left on the host" in message and "Pull requests: write" in message
    assert TOKEN not in message
    assert db.fix_pull_requests.docs[0]["state"] == "pushed"
    fake.refuse = None
    remote.commit({"other.txt": "x\n"})  # the target moved: the pushed branch is still the one used
    made = await opening(db, proposal(remote))
    assert made["branch"] == name and len(ours(remote)) == 1


@runs
async def test_a_refused_push_leaves_nothing_and_names_the_permission(hosted):
    remote, fake = hosted
    hook = remote.bare / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\nexit 1\n")
    hook.chmod(0o755)
    with pytest.raises(publish.PublishError, match="Contents: write") as refused:
        await opening(MemDB(), proposal(remote))
    assert "Nothing was left" in str(refused.value)
    assert ours(remote) == [] and fake.pulls == []


@runs
async def test_a_host_without_drafts_gets_an_ordinary_request_and_says_so(hosted):
    remote, fake = hosted
    fake.no_drafts = True
    assert (await opening(MemDB(), proposal(remote)))["draft"] is False


@runs
async def test_gitlab_gets_a_draft_merge_request(remote, fake, monkeypatch):
    point_at(monkeypatch, remote, fake, "gitlab")
    made = await opening(MemDB(), proposal(remote))
    sent = fake.pulls[0]["sent"]
    assert made["draft"] is True and sent["title"].startswith("Draft: ")
    assert sent["target_branch"] == "main" and sent["source_branch"] == made["branch"]
    assert fake.requests[-1][1] == "/projects/a%2Fb/merge_requests"
    assert fake.requests[-1][2]["PRIVATE-TOKEN"] == TOKEN


@pytest.mark.parametrize("over,why", [
    ({"verification": {"status": "not_checked", "verified": False}}, "no longer reports"),
    ({"verification": {"status": "failed", "verified": False}}, "no longer reports"),
    ({"verification": {}}, "no longer reports"),
    ({"diff": DIFF.replace("int", "float")}, "not the patch"),
])  # fmt: skip
@runs
async def test_only_the_verified_patch_that_was_shown(hosted, over, why):
    remote, fake = hosted
    with pytest.raises(publish.PublishError, match=why):
        await opening(MemDB(), proposal(remote, **over))
    assert ours(remote) == [] and fake.requests == []


@runs
async def test_without_a_token_nothing_is_tried(hosted):
    remote, fake = hosted
    with pytest.raises(publish.PublishError, match="token"):
        await opening(MemDB(), proposal(remote), token=None)


@runs
async def test_a_moved_branch_is_checked_again_and_used(hosted):
    pytest.importorskip("bandit")
    remote, fake = hosted
    made_for = proposal(remote)
    head = remote.commit({"other.txt": "x\n"})
    made = await opening(MemDB(), made_for)
    assert git(remote.bare, "rev-parse", f"{made['branch']}~1") == head
    assert f"checked again on commit {head[:12]}" in fake.pulls[0]["sent"]["body"]


@runs
async def test_a_moved_branch_on_which_the_check_no_longer_holds_is_refused(hosted):
    pytest.importorskip("bandit")
    remote, fake = hosted
    made_for = proposal(remote)
    remote.commit({"a.py": SOURCE + "eval(input())\n" * 8})
    with pytest.raises(publish.PublishError, match="moved"):
        await opening(MemDB(), made_for)
    assert ours(remote) == [] and fake.pulls == []


@runs
async def test_a_link_in_place_of_the_file_is_refused(hosted):
    remote, fake = hosted
    made_for = proposal(remote)
    (remote.work / "a.py").unlink()
    (remote.work / "a.py").symlink_to("/etc/hosts")
    remote.commit({})
    with pytest.raises(publish.PublishError):
        await opening(MemDB(), made_for)
    assert ours(remote) == [] and fake.pulls == []


@runs
async def test_the_push_itself_cannot_move_a_branch_even_forward(remote, monkeypatch):
    """The last guard, should the branch appear between the look and the push."""
    monkeypatch.setenv("FORTKNOXX_SCANNER_SANDBOX", "off")
    git(remote.work, "push", "-q", str(remote.bare), "HEAD:refs/heads/taken")
    before = remote.head("taken")
    (remote.work / "a.py").write_text("int(input())\n")
    git(remote.work, "commit", "-qam", "child")
    child = git(remote.work, "rev-parse", "HEAD")
    with pytest.raises(CloneError):
        await branch.push_new(str(remote.work), str(remote.bare), TOKEN, child, "taken")
    assert remote.head("taken") == before


@runs
async def test_a_patch_that_does_not_apply_is_said_in_those_words(hosted):
    remote, _ = hosted
    other = DIFF.replace("-eval(input())", "-exec(input())")
    with pytest.raises(publish.PublishError, match="does not apply"):
        await opening(MemDB(), proposal(remote, diff=other, patch_hash=proposals.patch_hash(other)))
    assert ours(remote) == []
