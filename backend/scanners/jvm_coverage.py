"""SpotBugs reads bytecode: say which of the repository's JVM source it could not see."""

from __future__ import annotations

import os
from collections.abc import Iterator

from scanners.problems import ScannerNotRun, scan_note, scan_problem

_SOURCE = (".java", ".kt", ".scala", ".groovy")
_SKIPPED = frozenset({".git", "node_modules"})
_NO_CLASS = frozenset({"package-info", "module-info"})  # need not compile to a class of their own


def _files(repo_path: str) -> Iterator[tuple[str, str]]:
    for folder, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in _SKIPPED]
        for name in files:
            yield folder, name


def _sources(repo_path: str) -> list[str]:
    return [
        os.path.relpath(os.path.join(folder, name), repo_path)
        for folder, name in _files(repo_path)
        if name.lower().endswith(_SOURCE)
    ]


def _without_class(sources: list[str], repo_path: str) -> list[str]:
    built = {n[: -len(".class")].split("$")[0] for _, n in _files(repo_path) if n.endswith(".class")}
    missing = []
    for source in sources:
        stem = os.path.splitext(os.path.basename(source))[0]
        if stem not in _NO_CLASS and not {stem, f"{stem}Kt"} & built:
            missing.append(source)
    return sorted(missing)


def check_coverage(repo_path: str, class_dirs: list[str]) -> None:
    """Raise if nothing was built; report source files that no class file stands for."""
    sources = _sources(repo_path)
    if not class_dirs:
        if sources:
            raise ScannerNotRun("The Java source was never compiled, so SpotBugs had nothing to analyse.")
        return
    missing = _without_class(sources, repo_path)
    java = [s for s in missing if s.lower().endswith(".java")]
    if java:
        scan_problem(
            f"SpotBugs did not analyse {len(java)} of {len(sources)} source files: "
            f"they have no compiled class, e.g. {java[0]}"
        )
    elif missing:  # other languages name classes freely, so this is not proof of a gap
        scan_note(
            f"SpotBugs found no compiled class named after {len(missing)} source files, e.g. {missing[0]}"
        )
