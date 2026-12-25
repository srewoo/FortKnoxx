"""Check every manifest entry against its repository.

    backend/venv/bin/python -m benchmarks.cve_corpus.verify --cache <dir>

This checks what a machine can: the fix commit exists, the vulnerable commit
is its parent, the fix changes the stated file and the stated lines exist. That
the lines hold the flaw the advisory describes was judged by reading them.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .fetch import FetchError, fetch_entry, git
from .manifest import DEFAULT_MANIFEST, Entry, load_manifest


def verify_entry(entry: Entry, cache: Path) -> list[str]:
    """Problems found; an empty list means the mechanical checks passed."""
    try:
        trees = fetch_entry(entry, cache)
        commit = git(trees.git_dir, "cat-file", "-p", entry.fix_commit)
    except FetchError as exc:
        return [str(exc)]
    problems = []
    parents = [line.split()[1] for line in commit.split("\n\n")[0].splitlines() if line.startswith("parent ")]
    if parents != [entry.vulnerable_commit]:
        problems.append("the vulnerable commit is not the only parent of the fix commit")
    if not trees.hunks:
        problems.append(f"the fix does not change {entry.file}")
    source = trees.vulnerable / entry.file
    if not source.is_file():
        return [*problems, f"{entry.file} does not exist at the vulnerable commit"]
    length = len(source.read_bytes().splitlines())
    if max(end for _, end in entry.lines) > length:
        problems.append(f"{entry.file} has only {length} lines")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cve-corpus-verify", description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--cache", type=Path, required=True)
    args = parser.parse_args(argv)
    manifest = load_manifest(args.manifest)
    bad = 0
    for entry in manifest.entries:
        problems = verify_entry(entry, args.cache)
        bad += bool(problems)
        print(f"{entry.id} {'ok' if not problems else '; '.join(problems)}", flush=True)
    print(f"{len(manifest.entries) - bad} of {len(manifest.entries)} entries verified")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
