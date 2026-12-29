"""Measure the static scanner on the real-CVE corpus.

    backend/venv/bin/python -m benchmarks.cve_corpus.run

Exit code 0: every entry was scanned. 2: at least one run failed (the results
say which; failed runs are not counted as misses).
"""

from __future__ import annotations

import argparse
import datetime as dt
import logging
import os
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from functools import partial
from pathlib import Path

from . import engines, report
from .fetch import FetchError, fetch_entry
from .manifest import DEFAULT_MANIFEST, LANGUAGES, Entry, load_manifest
from .provenance import code_revision
from .score import Outcome, Run, Totals, score_entry, summarise

logger = logging.getLogger("benchmark.cve_corpus")

REPO_ROOT = Path(__file__).resolve().parents[2]
SCANNERS = ("fortknoxx", "semgrep")


def _first_line(cmd: list[str | None], containing: str = "") -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=True).stdout
        return next(line.strip() for line in out.splitlines() if containing in line and line.strip())
    except (OSError, TypeError, StopIteration, subprocess.SubprocessError):
        return "unavailable"


def tool_versions(languages: set[str]) -> dict[str, str]:
    names = {name for lang in languages for name in engines.PIPELINE[lang]}
    versions = {n: _first_line([engines.find_engine(n), "--version"]) for n in names - {"gosec"}}
    versions["git"] = _first_line(["git", "--version"])
    if "gosec" in names:
        versions["go"] = _first_line(["go", "version"])
        # A locally built gosec answers "dev"; its build information names the release.
        # The "mod" line, not the "path" line above it, carries the release.
        built = _first_line(
            ["go", "version", "-m", engines.find_engine("gosec")], "mod\tgithub.com/securego/gosec"
        ).split()
        versions["gosec"] = built[2] if len(built) > 2 else "unavailable"
    return dict(sorted(versions.items()))


def _scan_entry(entry: Entry, cache: Path, cross_file: bool = False) -> dict[str, Outcome]:
    """One entry's trouble, a full disk included, must not abort the others."""
    try:
        return _measure(entry, cache, cross_file)
    except (FetchError, OSError) as exc:
        logger.error("%s: %s", entry.id, exc)
        return {scanner: Outcome(failure=f"fetch or checkout: {exc}"[:400]) for scanner in SCANNERS}


def _measure(entry: Entry, cache: Path, cross_file: bool) -> dict[str, Outcome]:
    trees = fetch_entry(entry, cache)
    extra = {"cross_file": True} if cross_file else {}
    by_commit: dict[str, dict[str, Run]] = {
        name: engines.scan_tree(entry.language, tree, entry.file, cache / "gocache", **extra)
        for name, tree in (("vulnerable", trees.vulnerable), ("fixed", trees.fixed))
    }
    return {
        scanner: score_entry(
            file=entry.file,
            lines=entry.lines,
            cwes=entry.cwes,
            hunks=trees.hunks,
            vulnerable=by_commit["vulnerable"][scanner],
            fixed=by_commit["fixed"][scanner],
        )  # fmt: skip
        for scanner in SCANNERS
    }


Scored = list[tuple[Entry, dict[str, Outcome]]]


def run_corpus(
    entries: list[Entry], cache: Path, jobs: int, on_done: Callable[[Scored], object], cross_file: bool = False
) -> Scored:
    """``on_done`` gets everything finished so far, so an interrupted run keeps its work."""
    finished: dict[int, tuple[Entry, dict[str, Outcome]]] = {}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        waiting = {pool.submit(_scan_entry, entry, cache, cross_file): at for at, entry in enumerate(entries)}
        for future in as_completed(waiting):
            entry = entries[waiting[future]]
            finished[waiting[future]] = (entry, future.result())
            logger.info("done %s (%s)", entry.id, entry.language)
            on_done([finished[at] for at in sorted(finished)])
    return [finished[at] for at in sorted(finished)]


def _save(out: Path, header: dict, scored: Scored) -> dict[tuple[str, str], Totals]:
    records = [
        {**e.model_dump(mode="json"), "outcomes": {s: asdict(o) for s, o in outcomes.items()}}
        for e, outcomes in scored
    ]
    totals = summarise((e.language, s, o) for e, outcomes in scored for s, o in outcomes.items())
    report.write(out, header, records, totals)
    return totals


def _header(revision: str, entries: list[Entry]) -> dict:
    packs = engines.sast_config.semgrep_configs()
    rules = [Path(c).name if Path(c).exists() else c for c in packs]
    return {
        "timestamp": dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ"),
        "manifest_revision": revision,
        "tools": tool_versions({e.language for e in entries}),
        "semgrep_rules": " ".join(rules),
        **code_revision(packs),
    }


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="cve-corpus", description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "fortknoxx-cve-corpus")
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--languages", default=",".join(LANGUAGES))
    parser.add_argument("--only", default="", help="comma-separated advisory ids")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--cross-file", action="store_true", help="add the experimental cross-file engine")
    parser.add_argument("--allow-local", action="store_true", help="accept file:// repositories (tests)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    manifest = load_manifest(args.manifest, allow_local=args.allow_local)
    wanted = set(args.languages.split(","))
    named = set(filter(None, args.only.split(",")))
    entries = [e for e in manifest.entries if e.language in wanted and (not named or e.id in named)]
    unknown = sorted((wanted - set(LANGUAGES)) | (named - {e.id for e in entries}))
    if not entries or unknown:
        logger.error("nothing to scan, or not in the manifest: %s", ", ".join(unknown) or args.languages)
        return 1
    # Semgrep otherwise asks its maker for newer versions on start-up.
    os.environ.setdefault("SEMGREP_ENABLE_VERSION_CHECK", "0")
    header = {
        **_header(manifest.revision, entries),
        "entries_expected": len(entries),
        "manifest_entries": len(manifest.entries),
        "cross_file": args.cross_file,
    }
    out = args.output or REPO_ROOT / "benchmarks" / "results" / "cve_corpus" / header["timestamp"]
    save = partial(_save, out, header)
    totals = save(run_corpus(entries, args.cache.resolve(), max(1, args.jobs), save, args.cross_file))
    print(f"\n{report.table(totals)}\n\nResults: {out}")
    return 2 if any(t.failed for t in totals.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
