"""The pull request check and the scanners agree on where a file is read."""

from __future__ import annotations

import pytest

from scanners import read_locations as where
from scanners.ci_workflow_scanner import discover_ci_files
from scanners.mcp.discovery import find_config_files
from services.pull_requests.changes import _switched_on


def _put(root, path):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("{}")


@pytest.mark.parametrize(("name", "folder"), sorted(where.FOLDER_CONFIGS.items()))
def test_a_config_read_only_in_its_folder(tmp_path, name, folder):
    _put(tmp_path, f"{folder}/{name}")
    _put(tmp_path, f"{folder}/disabled/{name}")
    assert [p.relative_to(tmp_path).as_posix() for p in find_config_files(tmp_path)] == [f"{folder}/{name}"]
    assert folder in where.TOOL_FOLDERS
    assert _switched_on(f"{folder}/disabled/{name}", f"{folder}/{name}")


@pytest.mark.parametrize("name", sorted(where.ROOT_FILES))
def test_a_file_read_at_the_root_is_switched_on_by_moving_it_there(name):
    assert _switched_on(f"templates/{name}", name)


@pytest.mark.parametrize("folder", sorted(where.TOOL_FOLDERS))
def test_every_tool_folder_counts_its_subfolders_as_elsewhere(folder):
    assert _switched_on(f"{folder}/disabled/x.json", f"{folder}/x.json")


def test_the_ci_scanner_reads_the_places_in_the_table(tmp_path):
    workflow = f"{where.GITHUB_WORKFLOWS}/ci.yml"
    for path in (workflow, f"{where.GITHUB_WORKFLOWS}/off/ci.yml", *where.GITLAB_CI_NAMES, where.JENKINSFILE):
        _put(tmp_path, path)
    found = {
        p.relative_to(tmp_path).as_posix()
        for paths in discover_ci_files(str(tmp_path)).values()
        for p in paths
    }
    assert found == {workflow, *where.GITLAB_CI_NAMES, where.JENKINSFILE}
    assert _switched_on(f"{where.GITHUB_WORKFLOWS}/off/ci.yml", workflow)
