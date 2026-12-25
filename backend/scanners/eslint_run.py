"""Run ESLint on everything it can read, and say what it could not.

``.gitignore`` is not an ignore list here (it can name tracked files) and
``package.json`` is not read: only the repository's ``.eslintignore`` is.
Our own ignore rules go into the same file, ahead of the repository's, so that
the repository's still win; on the command line they would override them.
"""

from __future__ import annotations

import asyncio
import codecs
import json
import os
import tempfile

from scanners.inline_suppression import files_with
from scanners.problems import ScannerNotRun, scan_problem
from utils import scanner_proc

TYPESCRIPT = (".ts", ".tsx", ".mts", ".cts")
EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", *TYPESCRIPT)
# ESLint drops dot files unless told otherwise; then tool, build and dependency folders must be named.
# "/**/node_modules/*" and not the folder itself, so a repository can still ask for one package.
DOT_FILES = ("!.*", ".git/", ".yarn/", ".next/", ".nuxt/", ".cache/", "/**/node_modules/*")


def ts_parser(node_modules: str) -> str | None:
    """The TypeScript parser installed beside ESLint, if there is one."""
    parser = os.path.join(node_modules, "@typescript-eslint", "parser")
    typescript = os.path.join(node_modules, "typescript")
    return parser if os.path.isdir(parser) and os.path.isdir(typescript) else None


def typescript_overrides(parser: str | None) -> dict:
    files = [f"*{extension}" for extension in TYPESCRIPT]
    return {"overrides": [{"files": files, "parser": parser}]} if parser else {}


async def _lint(cmd: list[str], repo_path: str, readable: list[str]) -> list[dict]:
    result = await asyncio.to_thread(
        scanner_proc.run, cmd, capture_output=True, text=True, timeout=300, cwd=repo_path,
        extra_env={"ESLINT_USE_FLAT_CONFIG": "false"}, needs_network=False, checkout=repo_path,
        readable=readable,
    )  # fmt: skip
    if result.returncode == 2 and "files matching the glob pattern" in result.stderr:
        raise ScannerNotRun(
            "The repository's .eslintignore excludes every JavaScript and TypeScript file, "
            "so ESLint analysed nothing."
        )
    # Exit 1 = problems found; 2 = configuration or crash.
    if result.returncode not in (0, 1) or not result.stdout.strip():
        raise RuntimeError(f"ESLint exited {result.returncode}: {result.stderr.strip()[:300]}")
    return json.loads(result.stdout)


def _write_ignore(repo_path: str, target: str) -> None:
    own = os.path.join(repo_path, ".eslintignore")
    theirs = b""
    if not os.path.islink(own) and os.path.isfile(own):
        with open(own, "rb") as handle:
            theirs = handle.read().removeprefix(codecs.BOM_UTF8)
    with open(target, "wb") as handle:  # without one, ESLint reads package.json's eslintIgnore
        handle.write("".join(f"{pattern}\n" for pattern in DOT_FILES).encode() + theirs)


async def lint(
    base: list[str], repo_path: str, readable: list[str] | None = None
) -> tuple[list[dict], list[dict] | None]:
    """``(every, visible)``: without and with the code's comments; None if there are none."""
    with tempfile.TemporaryDirectory(prefix="fkx-eslint-") as work:
        ignore = os.path.join(os.path.realpath(work), "ignore")
        _write_ignore(repo_path, ignore)
        cmd = [*base, "--ext", ",".join(EXTENSIONS), "--ignore-path", ignore]
        seen = [ignore, *(readable or [])]
        every = await _lint([*cmd, "--no-inline-config"], repo_path, seen)
        commented = any(files_with(repo_path, "eslint", lambda name: name.endswith(EXTENSIONS)))
        visible = await _lint(cmd, repo_path, seen) if commented else None
    return every, visible


def report_unanalysed(data: list[dict], has_ts_parser: bool) -> None:
    broken = [str(f.get("filePath")) for f in data if any(m.get("fatal") for m in f.get("messages", []))]
    if not broken:
        return
    typescript = sum(path.endswith(TYPESCRIPT) for path in broken)
    why = f"{typescript} of them TypeScript"
    if typescript and not has_ts_parser:
        why += ", and no TypeScript parser is installed (@typescript-eslint/parser)"
    scan_problem(f"ESLint could not analyse {len(broken)} files ({why}), e.g. {os.path.basename(broken[0])}")
