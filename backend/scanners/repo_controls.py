"""Files a repository can commit to narrow what a tool reports.

A default-branch scan honours them and names them on the scanner run; a
pull-request scan restores exactly these from the target branch. Project files
a build needs (pyproject.toml, setup.cfg, package.json) are deliberately
absent: the wrappers tell their tools not to read suppressions from those.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path

from scanners.control_entries import count_entries
from scanners.problems import scan_note

# tool -> patterns from the repository root; "**/" means at any depth.
SUPPRESSION_FILES: dict[str, tuple[str, ...]] = {
    "semgrep": (".semgrepignore", "**/.semgrepignore"),
    "gitleaks": (".gitleaks.toml", ".gitleaksignore"),
    "trivy": (".trivyignore", ".trivyignore.yaml", "trivy.yaml"),
    "checkov": (".checkov.yaml", ".checkov.yml"),
    "bandit": ("**/.bandit",),
    "eslint": (".eslintignore",),
    "njsscan": (".njsscan",),
    "hadolint": (".hadolint.yaml", ".hadolint.yml"),
    "shellcheck": ("**/.shellcheckrc", "**/shellcheckrc"),
    "flake8": (".flake8",),
    "pylint": (".pylintrc", "pylintrc"),
    "sqlfluff": ("**/.sqlfluffignore", "**/.sqlfluff"),
    "grype": (".grype.yaml",),
    "syft": (".syft.yaml",),
    "osv_scanner": ("**/osv-scanner.toml",),
    "snyk": (".snyk",),
    "brakeman": ("config/brakeman.ignore", "config/brakeman.yml"),
    "cargo_audit": (".cargo/audit.toml",),
    "radon": ("radon.cfg",),
    "kics": ("kics.config",),
    "horusec": ("horusec-config.json",),
    "ci_workflow_scanner": ("zizmor.yml", ".github/zizmor.yml"),
    "fortknoxx": (".fortknoxx/ignore.yml",),
}

# The patterns our wrappers really let the tool read, established by running it.
# A tool started without a cwd runs in its own empty home, so it does not see the
# others, or the wrapper switches them off (Checkov, Bandit, Hadolint, ShellCheck and SQLFluff are
# started so that nothing in the repository configures them: ADR-019). Brakeman, kics and zizmor are not
# installed here, so their files are listed as their documentation says.
_HONOURED: dict[str, tuple[str, ...]] = {
    "semgrep": SUPPRESSION_FILES["semgrep"],
    "njsscan": SUPPRESSION_FILES["semgrep"],
    "gitleaks": SUPPRESSION_FILES["gitleaks"],
    "eslint": SUPPRESSION_FILES["eslint"],
    "trivy": (".trivyignore",),
    "osv_scanner": SUPPRESSION_FILES["osv_scanner"],
    "snyk": SUPPRESSION_FILES["snyk"],
    "brakeman": SUPPRESSION_FILES["brakeman"],
    "kics": SUPPRESSION_FILES["kics"],
    "ci_workflow_scanner": SUPPRESSION_FILES["ci_workflow_scanner"],
}

# Comments in the code: whether a finding they hide can still be seen.
INLINE_SUPPRESSION: dict[str, str] = {
    "semgrep": "reported and marked (SARIF suppressions)",
    "njsscan": "nosemgrep is reported and marked; njsscan-ignore has no effect on code rules",
    "bandit": "nosec is switched off; findings it would hide are marked",
    "gitleaks": "gitleaks:allow is switched off; findings on such lines are marked",
    "trufflehog": "no switch: the working tree is re-read without the comment; history is not",
    "checkov": "skipped checks are reported and marked",
    "eslint": "directives are switched off; findings they would hide are marked",
    "gosec": "reported and marked (-track-suppressions)",
    "hadolint": "pragmas are switched off; findings they would hide are marked",
    "shellcheck": "no switch: a copy without the directive is checked and the difference marked",
    "flake8": "noqa is switched off; findings it would hide are marked",
    "sqlfluff": "noqa is switched off; findings it would hide are marked",
    "pylint": "line disables are reported without the original text; skipped files are only named",
    "horusec": "no comment was seen to hide anything (version 2.8)",
    "trivy": "only dependency results are read; comments do not apply to them",
    "grype": "no inline comments",
    "kics": "not verified: kics-scan comments may hide results that cannot be seen",
    "ci_workflow_scanner": "not verified: zizmor ignore comments may hide results that cannot be seen",
    "brakeman": "not verified",
    "codeql": "not verified",
    "pyre": "not verified: pyre-ignore and pyre-fixme comments may hide results that cannot be seen",
    "spotbugs": "not verified: @SuppressFBWarnings annotations may hide results that cannot be seen",
    "snyk": "not verified",
}

_MAX_NAMED = 20  # a repository can hold thousands of them
_DEPENDENCIES = frozenset({"node_modules", "bower_components", "vendor", "venv", ".venv"})
# Folders whose files a wrapper never hands to its tool. The other tools read them there too.
_UNREAD: dict[str, frozenset[str]] = {
    "shellcheck": frozenset({"node_modules", "venv", ".venv", "__pycache__"}),
}


@dataclass(frozen=True)
class RepoControl:
    path: str
    tool: str
    entries: int | None  # None: not readable as a plain file (a link, or too large)
    in_effect: bool


def _matches(relative: str, pattern: str) -> bool:
    if pattern.startswith("**/"):
        return fnmatch(relative.rsplit("/", 1)[-1], pattern[3:])
    return relative == pattern


def _files(root: str) -> Iterator[str]:
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files):
            yield Path(folder, name).relative_to(root).as_posix()


def _honoured(root: str, tool: str, relative: str) -> bool:
    if tool in ("semgrep", "njsscan") and not os.path.isfile(os.path.join(root, ".semgrepignore")):
        return False  # without a root one the wrapper switches every .semgrepignore off
    if _UNREAD.get(tool, frozenset()) & set(relative.split("/")[:-1]):
        return False
    if tool == "eslint" and os.path.islink(os.path.join(root, relative)):
        return False  # the wrapper does not follow it
    return any(_matches(relative, p) for p in _HONOURED.get(tool, ()))


def suppression_files(root: str) -> list[RepoControl]:
    """Every control file in the checkout, once per tool it belongs to.

    Inside dependency folders only the files a tool really reads are listed.
    """
    found: list[RepoControl] = []
    for relative in _files(root):
        for tool, patterns in SUPPRESSION_FILES.items():
            if any(_matches(relative, p) for p in patterns):
                honoured = _honoured(root, tool, relative)
                if not honoured and _DEPENDENCIES & set(relative.split("/")[:-1]):
                    continue
                found.append(RepoControl(relative, tool, count_entries(Path(root, relative)), honoured))
    return found


def _sentence(scanner: str, root: str, relative: str) -> str:
    entries = count_entries(Path(root, relative))
    counted = "entries not counted" if entries is None else f"{entries} entries"
    return f"The repository's {relative} ({counted}) narrowed what {scanner} reports."


def report_repo_controls(scanner: str, root: str) -> list[str]:
    """Say on the scanner run which repository files narrowed it. Reads files: run it in a thread."""
    if not _HONOURED.get(scanner):
        return []
    found = [relative for relative in _files(root) if _honoured(root, scanner, relative)]
    said = [_sentence(scanner, root, relative) for relative in found[:_MAX_NAMED]]
    if len(found) > _MAX_NAMED:
        said.append(f"{len(found) - _MAX_NAMED} more repository files narrowed what {scanner} reports.")
    for sentence in said:
        scan_note(sentence)
    return said
