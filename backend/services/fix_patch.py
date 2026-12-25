"""Apply a proposed patch to a throwaway copy, and check the result still parses.

Only the finding's own file is copied (Checkov also needs its sibling Terraform
files). Nothing else from the repository comes along, so its scanner settings
cannot hide a finding, or run code, while the fix is checked.
"""

from __future__ import annotations

import ast
import importlib
import json
import re
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path

import yaml

from utils import scanner_proc

# git headers that change more than the content of one existing file.
_BEYOND_CONTENT = (
    "rename ", "copy ", "new file mode", "deleted file mode", "old mode", "new mode",
    "GIT binary patch", "+++ /dev/null", "--- /dev/null",
)  # fmt: skip


class PatchError(ValueError):
    """The patch cannot be applied to the finding's file."""


def refuse_other_changes(diff: str) -> None:
    if any(line.startswith(_BEYOND_CONTENT) for line in diff.splitlines()):
        raise PatchError("The patch does more than edit the content of the finding's file")


def _copy(checkout: Path, rel: str, workspace: Path, with_suffixes: tuple[str, ...]) -> None:
    source = checkout / rel
    wanted = [source, *(p for p in source.parent.iterdir() if p.suffix in with_suffixes)]
    for path in wanted:
        if path.is_file() and not path.is_symlink():
            target = workspace / path.relative_to(checkout)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)


def _apply(workspace: Path, diff: str) -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".patch") as patch:
        patch.write(diff if diff.endswith("\n") else diff + "\n")
        patch.flush()
        # Without the ceiling, git would look for a repository above and silently skip the patch.
        done = scanner_proc.run(
            ["git", "apply", "--whitespace=nowarn", patch.name],
            cwd=str(workspace), checkout=str(workspace), repo_writable=True, readable=[patch.name],
            extra_env={"GIT_CEILING_DIRECTORIES": str(workspace.parent)},
            capture_output=True, text=True, timeout=30, needs_network=False,
        )  # fmt: skip
    if done.returncode != 0:
        raise PatchError(f"git apply failed: {done.stderr.strip()[:300]}")


def build_copies(
    checkout: str, rel: str, diff: str, root: Path, with_suffixes: tuple[str, ...]
) -> tuple[Path, Path]:
    """``(original, patched)`` copies under ``root``."""
    refuse_other_changes(diff)
    base = Path(checkout).resolve()
    source = base / rel
    if not source.resolve().is_relative_to(base) or source.is_symlink() or not source.is_file():
        raise PatchError("The finding's file is not a regular file in the checked-out code")
    original, patched = root / "original", root / "patched"
    for workspace in (original, patched):
        workspace.mkdir()
        _copy(base, rel, workspace, with_suffixes)
    _apply(patched, diff)
    if (patched / rel).read_bytes() == (original / rel).read_bytes():
        raise PatchError("The patch changes nothing in the finding's file")
    return original, patched


def _grammar(module: str, factory: str = "language") -> Callable[[Path], bool]:
    def check(path: Path) -> bool:
        from tree_sitter import Language, Parser

        language = Language(getattr(importlib.import_module(module), factory)())
        return not Parser(language).parse(path.read_bytes()).root_node.has_error

    return check


def _hcl(path: Path) -> None:
    import hcl2

    hcl2.loads(path.read_text(encoding="utf-8"))


_DOCKER_INSTRUCTIONS = frozenset(
    "ADD ARG CMD COPY ENTRYPOINT ENV EXPOSE FROM HEALTHCHECK LABEL MAINTAINER ONBUILD RUN SHELL "
    "STOPSIGNAL USER VOLUME WORKDIR".split()
)


def _dockerfile(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    # Heredocs and a changed escape character need Docker's own parser: say "cannot tell".
    if "<<" in text or re.search(r"(?im)^#\s*escape\s*=", text):
        raise LookupError("Dockerfile syntax this check does not read")
    # Docker drops comment and blank lines before it joins continued lines.
    kept = [line.rstrip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    logical = [parts.split(None, 1) for parts in re.sub(r"\\\n", " ", "\n".join(kept)).splitlines()]
    known = all(len(parts) == 2 and parts[0].upper() in _DOCKER_INSTRUCTIONS for parts in logical)
    return known and any(parts[0].upper() == "FROM" for parts in logical)


def _is_dockerfile(name: str) -> bool:
    lowered = name.lower()
    return lowered == "dockerfile" or lowered.startswith("dockerfile.") or lowered.endswith(".dockerfile")


_PARSERS: dict[str, Callable[[Path], object]] = {
    ".py": lambda p: ast.parse(p.read_bytes()),
    ".json": lambda p: json.loads(p.read_text(encoding="utf-8")),
    # compose, not load: CloudFormation tags such as !Sub are valid YAML.
    ".yaml": lambda p: list(yaml.compose_all(p.read_text(encoding="utf-8"), Loader=yaml.SafeLoader)),
    ".yml": lambda p: list(yaml.compose_all(p.read_text(encoding="utf-8"), Loader=yaml.SafeLoader)),
    ".tf": _hcl,
    ".js": _grammar("tree_sitter_javascript"),
    ".jsx": _grammar("tree_sitter_javascript"),
    ".cjs": _grammar("tree_sitter_javascript"),
    ".mjs": _grammar("tree_sitter_javascript"),
    ".ts": _grammar("tree_sitter_typescript", "language_typescript"),
    ".tsx": _grammar("tree_sitter_typescript", "language_tsx"),
    ".java": _grammar("tree_sitter_java"),
    ".go": _grammar("tree_sitter_go"),
}


def parses(path: Path) -> bool | None:
    """Whether the file is syntactically valid; None when there is no parser for it."""
    parser = _PARSERS.get(path.suffix.lower()) or (_dockerfile if _is_dockerfile(path.name) else None)
    if parser is None:
        return None
    try:
        return parser(path) is not False
    except (LookupError, ImportError):
        return None
    except Exception:  # noqa: BLE001 - every parser has its own error types; all mean "invalid"
        return False
