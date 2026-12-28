"""Links in a checkout cannot lead a tool, or a wrapper, out of it (ADR-019)."""

from __future__ import annotations

import asyncio
import os
import subprocess
from pathlib import Path

import pytest

from services.release_gate import evaluate_gate
from services.scan_pipeline import persist
from services.scan_pipeline.refine import Refined
from services.scan_pipeline.repo_clone import clone_repository
from utils import checkout_links
from utils.checkout_view import checkout_view, write_new
from utils.scanner_health import ScanExecutionReport


def _hostile(tmp_path: Path) -> Path:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "token").write_text("secret")
    repo = tmp_path / "origin"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text("x = 1\n")
    (repo / "absolute").symlink_to(outside / "token")
    (repo / "relative").symlink_to("../outside/token")
    (repo / "folder").symlink_to(outside)
    (repo / "dangling").symlink_to(tmp_path / "not-there")
    (repo / "chain").symlink_to("folder/token")
    (repo / "device").symlink_to("/dev/zero")
    (repo / "loop").symlink_to("loop")
    (repo / "inside").symlink_to("src/a.py")
    (repo / "inside-folder").symlink_to("src")
    (repo / "inside-dangling").symlink_to("src/later.py")
    return repo


_OUT = {"absolute", "relative", "folder", "dangling", "chain", "device", "loop"}
_IN = {"inside", "inside-folder", "inside-dangling", "src"}


def test_links_that_leave_the_checkout_are_removed_and_counted(tmp_path: Path) -> None:
    repo = _hostile(tmp_path)
    os.mkfifo(repo / "src" / "pipe")
    assert checkout_links.strip_links(str(repo)) == len(_OUT) + 1
    assert set(os.listdir(repo)) == _IN
    assert (repo / "inside").read_text() == "x = 1\n"
    assert (tmp_path / "outside" / "token").read_text() == "secret"
    checkout_links.forget(str(repo))
    assert checkout_links.removed_count(str(repo)) == 0


@pytest.mark.usefixtures("remote_on_disk")
def test_a_real_clone_has_no_link_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _hostile(tmp_path)
    git = ["git", "-C", str(repo), "-c", "user.email=a@b.c", "-c", "user.name=a"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run([*git, *args], check=True, capture_output=True)
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path / "clones"))
    path = asyncio.run(clone_repository(f"file://{repo}", None, None, "hostile"))
    assert set(os.listdir(path)) == _IN | {".git"}
    assert checkout_links.removed_count(path) == len(_OUT)
    persist.cleanup(path)
    assert checkout_links.removed_count(path) == 0


@pytest.mark.usefixtures("remote_on_disk")
def test_attributes_and_submodules_of_a_repository_run_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, marker = tmp_path / "origin", tmp_path / "marker"
    repo.mkdir()
    (repo / ".gitattributes").write_text("*.txt filter=evil diff=evil\n")
    (repo / ".gitconfig").write_text(f'[filter "evil"]\n\tsmudge = touch {marker}\n')
    (repo / ".gitmodules").write_text(f'[submodule "x"]\n\tpath = x\n\turl = ext::touch {marker}\n')
    (repo / "a.txt").write_text("a\n")
    git = ["git", "-C", str(repo), "-c", "user.email=a@b.c", "-c", "user.name=a"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run([*git, *args], check=True, capture_output=True)
    monkeypatch.setenv("FORTKNOXX_CLONE_DIR", str(tmp_path / "clones"))
    persist.cleanup(asyncio.run(clone_repository(f"file://{repo}", None, None, "attributes")))
    assert not marker.exists()


def test_the_count_is_a_status_reason_that_blocks_nothing() -> None:
    reason = checkout_links.status_reason(3)
    assert reason["count"] == 3
    assert checkout_links.failures([reason, {"scanner": "semgrep", "reason": "failed"}]) == [
        {"scanner": "semgrep", "reason": "failed"}
    ]
    gate = evaluate_gate({"status": "partial", "status_reasons": [reason]}, [])
    assert not any("checkout" in text for text in gate["reasons"])


def test_a_finished_scan_records_the_removed_links() -> None:
    refined = Refined(vulnerabilities=[])
    report = ScanExecutionReport(scan_id="s")
    report.record_scanner_result("semgrep", success=True)  # a scan where nothing ran is failed
    done = persist.build_completion(
        report, refined, {}, [], [], {},
        required_scanners=(), total_files=1, removed_links=2,
    )  # fmt: skip
    assert done["status"] == "completed"
    assert done["status_reasons"] == [checkout_links.status_reason(2)]


def test_a_view_keeps_inner_links_and_never_follows_one_out(tmp_path: Path) -> None:
    repo = _hostile(tmp_path)
    with checkout_view(str(repo), lambda name: True) as view:
        assert (Path(view) / "inside").is_symlink()
        assert (Path(view) / "inside").resolve() == Path(view) / "src" / "a.py"
        assert (Path(view) / "inside-folder" / "a.py").read_text() == "x = 1\n"
        assert not any((Path(view) / name).exists() for name in _OUT)


def test_a_new_file_is_never_written_through_a_link(tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("keep")
    (tmp_path / "config").symlink_to(victim)
    with pytest.raises(FileExistsError):
        write_new(str(tmp_path / "config"), "overwritten")
    assert victim.read_text() == "keep"
