"""Where the tools read their files: one table for the scanners and the pull request check.

The scanners look for files by these names. The pull request check treats a
file moved into one of these places as switched on, so it must not keep its own list.
"""

from __future__ import annotations

from pathlib import PurePosixPath

# MCP host configs read wherever they lie, and those read only directly in one folder.
MCP_CONFIG_NAMES = frozenset({".mcp.json", "mcp.json", "claude_desktop_config.json"})
FOLDER_CONFIGS = {"settings.json": ".vscode"}
# Folders a developer tool reads at the top of a project. Which subfolders it reads differs.
TOOL_FOLDERS = frozenset({".claude", ".cursor", *FOLDER_CONFIGS.values()})

GITHUB_WORKFLOWS = ".github/workflows"  # only the files directly in it, only at the root
GITLAB_CI_NAMES = (".gitlab-ci.yml", ".gitlab-ci.yaml")
JENKINSFILE = "Jenkinsfile"
CURSOR_RULES = ".cursorrules"
# Files the tool that runs them reads at the root of the repository.
ROOT_FILES = frozenset({*GITLAB_CI_NAMES, JENKINSFILE, ".mcp.json", CURSOR_RULES})


def _tool_place(path: PurePosixPath) -> tuple[bool, tuple[str, ...]] | None:
    """``(at the root, folders from the tool folder down)``; None outside tool folders."""
    folders = path.parts[:-1]
    for index in range(len(folders) - 1, -1, -1):
        if folders[index] in TOOL_FOLDERS:
            return index == 0, folders[index:]
    return None


def moved_into_read_place(old: str, new: str) -> bool:
    """Does the move put the file where a tool reads it, from somewhere it did not?

    Exact spellings: CI reads ``.github/workflows``, not ``.github/Workflows`` or a
    folder below. A subfolder of a tool folder is somewhere else. A project folder
    that moves takes its tool folder along, unless it lands at the root.
    """
    before, after = PurePosixPath(old), PurePosixPath(new)
    if before.parent == after.parent:
        return False
    if after.parent.as_posix() == GITHUB_WORKFLOWS:
        return True
    if after.parent.as_posix() == "." and after.name in ROOT_FILES:
        return True
    target = _tool_place(after)
    if target is None:
        return False
    source = _tool_place(before)
    return source is None or source[1] != target[1] or (target[0] and not source[0])
