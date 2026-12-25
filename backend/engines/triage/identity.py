"""A stable identity for a finding, so a human's decision survives the next scan.

Code findings are identified by file, weakness and the surrounding source lines,
not by line number: code added above doesn't change the identity, editing the
code itself does (and the finding is then shown again).
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .advisories import advisory_ids, is_dependency, package_of, primary_id
from .code_block import Place, Source
from .cwe_map import normalise_cwe

logger = logging.getLogger(__name__)

_CONTEXT = 2
# What tells look-alikes apart without saying on which line they are.
_APART = ("rule_id", "category", "title", "detected_by", "column", "param", "method")


def _source(finding: dict[str, Any], repo_path: str, read: dict[str, Source | None]) -> Source | None:
    """The source file of a finding that names a line of it. ``read`` keeps each file for the next one."""
    line = finding.get("line_start")
    if not isinstance(line, int) or line < 1:
        return None
    name = str(finding.get("file_path") or "")
    if name not in read:
        read[name] = None
        root = Path(repo_path).resolve()
        path = (root / name).resolve()
        try:
            if path.is_relative_to(root) and path.is_file():
                read[name] = Source(path.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError as exc:
            logger.warning("Cannot read %s to identify a finding: %s", path, exc)
    return read[name]


def _context(finding: dict[str, Any], source: Source | None) -> str:
    line = finding.get("line_start")
    if source is not None:
        return "\n".join(source.lines[max(0, line - 1 - _CONTEXT) : line + _CONTEXT])
    return f"{finding.get('title')}|{line}|{finding.get('code_snippet') or ''}"


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def finding_identity(
    finding: dict[str, Any],
    repo_path: str,
    read: dict[str, Source | None] | None = None,
    recorded_as: str | None = None,
) -> str:
    """``recorded_as``: the path the file had when the identity to compare with was made."""
    if is_dependency(finding):
        name, version = package_of(finding)
        return _hash(f"dep|{name}|{version}|{primary_id(advisory_ids(finding)) or finding.get('title')}")
    weakness = normalise_cwe(finding.get("cwe")) or finding.get("rule_id") or finding.get("category")
    source = _source(finding, repo_path, {} if read is None else read)
    code = re.sub(r"\s+", " ", _context(finding, source)).strip()
    return _hash(
        f"code|{recorded_as or finding.get('file_path')}|{finding.get('url') or ''}|{weakness}|{code}"
    )


def _named(finding: dict[str, Any], base: str, place: Place | None) -> str:
    """The identity, built from the same parts whether or not a look-alike exists."""
    rule = finding.get("rule_id") or finding.get("category") or finding.get("detected_by")
    return _hash(f"{base}|{rule}|{place.headers if place else ''}")


def identities_at(finding: dict[str, Any], repo_path: str, old_path: str) -> tuple[str, str]:
    """The identity, and the one used before it, that a finding had while its file was ``old_path``."""
    read: dict[str, Source | None] = {}
    base = finding_identity(finding, repo_path, read, recorded_as=old_path)
    if is_dependency(finding):
        return base, base
    source = _source(finding, repo_path, read)
    return _named(finding, base, source.place_of(finding["line_start"]) if source else None), base


def _apart(finding: dict[str, Any]) -> str:
    start, end = finding.get("line_start"), finding.get("line_end")
    span = end - start if isinstance(start, int) and isinstance(end, int) else ""
    keys = "|".join(str(finding.get(k) or "") for k in _APART)
    return f"{keys}|{span}"


def _position(finding: dict[str, Any]) -> tuple[int, int, str, str]:
    """Order in the file, not the order a scanner happened to report in."""
    start, end = (
        n if isinstance(n, int) else 0 for n in (finding.get("line_start"), finding.get("line_end"))
    )
    return start, end, str(finding.get("code_snippet")), str(finding.get("description"))


def _separate(group: list[dict[str, Any]], places: list[Place | None]) -> None:
    """Identities for findings whose code looks the same, none of them tied to a line number."""
    names = [_apart(finding) for finding in group]
    shared = Counter(names)
    for index, (name, place) in enumerate(zip(names, places, strict=True)):
        if shared[name] > 1 and place:
            names[index] = f"{name}|{place.block}|{place.offset}"
    shared, seen = Counter(names), Counter()
    for finding, name in sorted(zip(group, names, strict=True), key=lambda pair: _position(pair[0])):
        if shared[name] > 1:
            # Nothing tells them apart but their order. With the count in it, a decision
            # lasts while there are as many copies, and is asked again once there aren't.
            seen[name] += 1
            name = f"{name}|{seen[name]} of {shared[name]}"
        finding["fingerprint"] = _hash(f"{finding['fingerprint']}|{name}")


def set_identities(findings: list[dict[str, Any]], repo_path: str) -> None:
    """Give each finding its identity; no two findings of one scan share it.

    Copies of a block of code, or two rules on one line, would otherwise share a
    person's decision. ``legacy_fingerprint`` is the identity used before rule and
    enclosing code were part of it, set only where one finding alone can claim it.
    """
    groups: dict[str, list[tuple[dict[str, Any], Place | None]]] = {}
    bases: dict[str, list[dict[str, Any]]] = {}
    read: dict[str, Source | None] = {}
    for finding in findings:
        base = finding["fingerprint"] = finding_identity(finding, repo_path, read)
        if is_dependency(finding):
            continue
        source = _source(finding, repo_path, read)
        place = source.place_of(finding["line_start"]) if source else None
        finding["fingerprint"] = _named(finding, base, place)
        groups.setdefault(finding["fingerprint"], []).append((finding, place))
        bases.setdefault(base, []).append(finding)
    for group in groups.values():
        if len(group) > 1:
            _separate([finding for finding, _ in group], [place for _, place in group])
    for base, claimants in bases.items():
        if len(claimants) == 1:
            claimants[0]["legacy_fingerprint"] = base
