"""FortKnoxx's own files of a repository, as the target branch has them.

They decide what a pull request's findings are compared against, so they come
from git objects of the target branch: never from the pull request's files, and
never through a link, which the pull request could point anywhere.
"""

from __future__ import annotations

from dataclasses import dataclass

from services.scan_pipeline.repo_clone import run_git

OWNED_DIR = ".fortknoxx"
# The files FortKnoxx reads. Anything else in the folder is ordinary content of the repository.
OWNED_FILES = (f"{OWNED_DIR}/ignore.yml", f"{OWNED_DIR}/mcp-approved.json")
_FILE_MODES = ("100644", "100755")
_LINK_MODES = ("120000", "160000")  # symbolic link, submodule


def is_owned(path: str) -> bool:
    """Any spelling: a checkout on a case-insensitive disk reads ``.FortKnoxx`` too."""
    return path.casefold() in OWNED_FILES


@dataclass(frozen=True)
class _Git:
    cwd: str
    url: str
    token: str | None

    async def __call__(self, *args: str) -> str:
        return await run_git(list(args), cwd=self.cwd, url=self.url, token=self.token)


async def _entries(git: _Git, commit: str) -> dict[str, tuple[str, str]]:
    """``path -> (mode, object id)`` of ``.fortknoxx`` and of the files in it that FortKnoxx reads."""
    listed = await git("ls-tree", "-z", commit, "--", f":(literal){OWNED_DIR}")
    if listed.startswith("040000"):
        wanted = [f":(literal){name}" for name in OWNED_FILES]
        listed += await git("ls-tree", "-z", commit, "--", *wanted)
    found = {}
    for row in filter(None, listed.split("\0")):
        meta, path = row.split("\t", 1)
        mode, _kind, object_id = meta.split()
        found[path] = (mode, object_id)
    return found


def _below_link(path: str, links: set[str]) -> bool:
    return any(path == link or path.startswith(f"{link}/") for link in links)


async def read_owned_config(
    target: str, head: str, cwd: str, url: str, token: str | None
) -> tuple[dict[str, str], list[str]]:
    """The target branch's files, and a note for every link that was ignored."""
    git = _Git(cwd, url, token)
    links: set[str] = set()
    notes: list[str] = []
    wanted = await _entries(git, target)
    for where, entries in (("target branch", wanted), ("pull request", await _entries(git, head))):
        for path, (mode, _) in sorted(entries.items()):
            if mode in _LINK_MODES:
                links.add(path)
                notes.append(f"{path} is a link on the {where}; it was ignored")
    files: dict[str, str] = {}
    for path, (mode, object_id) in sorted(wanted.items()):
        if mode in _FILE_MODES and path != OWNED_DIR and not _below_link(path, links):
            files[path] = await git("cat-file", "blob", object_id)
    return files, notes
