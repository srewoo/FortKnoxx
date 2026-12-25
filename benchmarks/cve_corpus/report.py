"""Turn scored entries into ``results.json`` and ``results.md``."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .score import Totals


def _share(part: int, whole: int) -> str:
    return f"{part}/{whole} ({part / whole:.0%})" if whole else "n/a"


def table(totals: dict[tuple[str, str], Totals]) -> str:
    lines = [
        "| Language | Scanner | Scored | Detected in the flaw's lines | Same file (lenient) "
        "| Still reported at the fix | Failed runs |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for (language, scanner), t in totals.items():
        lines.append(
            f"| {language} | {scanner} | {t.scored}/{t.entries} | {_share(t.in_range, t.scored)} "
            f"| {_share(t.same_file, t.scored)} | {_share(t.still_reported, t.fixed_scored_of_detected)} "
            f"| {t.failed} |"
        )
    return "\n".join(lines)


def _replace(path: Path, text: str) -> None:
    """Never leave a half-written result behind: a run can be stopped at any moment."""
    partial = path.with_name(path.name + ".part")
    partial.write_text(text + "\n")
    partial.replace(path)


def write(out: Path, header: dict, entries: list[dict], totals: dict[tuple[str, str], Totals]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    summary = {
        f"{lang}/{scanner}": {**asdict(t), "recall": t.recall} for (lang, scanner), t in totals.items()
    }
    _replace(out / "results.json", json.dumps({**header, "summary": summary, "entries": entries}, indent=1))
    tools = "; ".join(f"{name}: {version}" for name, version in header["tools"].items())
    failures = [
        f"- {e['id']} ({scanner}): {outcome['failure']}"
        for e in entries
        for scanner, outcome in e["outcomes"].items()
        if outcome["failure"]
    ]
    text = [
        "# Real-CVE corpus results",
        "",
        f"Run {header['timestamp']}, manifest {header['manifest_revision']}. {tools}.",
        f"Semgrep rules: {header['semgrep_rules']}.",
        "",
        table(totals),
    ]
    if len(entries) < header["entries_expected"]:
        text[1:1] = ["", f"**Unfinished run: {len(entries)} of {header['entries_expected']} entries.**"]
    if failures:
        text += ["", "## Failed runs (not counted as misses)", "", *failures]
    _replace(out / "results.md", "\n".join(text))
