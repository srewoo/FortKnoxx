"""Whether a proposed fix really removes the finding, recorded step by step.

``verified`` means: the patch applies, and the scanner that reported the finding
no longer reports it on the patched file. Each step is passed, failed or
not_checked; nothing that was not looked at is ever recorded as passed.
"""

from __future__ import annotations

import asyncio
import difflib
import tempfile
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from engines.triage.cwe_map import canonical_cwe_family
from services import fix_patch, fix_rescan
from services.fix_mutes import adds_mute, unmute

PASSED, FAILED, NOT_CHECKED = "passed", "failed", "not_checked"
_NO_TESTS = "FortKnoxx has no sandbox for running a repository's own tests, so none were run"
_GENERIC = {"secret-exposure", "iac-misconfiguration", "vulnerable-dependency"}
_LINE_SLACK = 3


def _step(status: str, reason: str) -> dict[str, str]:
    return {"status": status, "reason": reason}


def record(applies: dict, gone: dict, *, scanner: str, blocked: str | None = None) -> dict[str, Any]:
    steps = {"applies": applies, "finding_gone": gone, "tests_passed": _step(NOT_CHECKED, _NO_TESTS)}
    checked = [applies["status"], gone["status"]]
    status = FAILED if FAILED in checked else NOT_CHECKED
    if checked == [PASSED, PASSED] and not blocked:
        status = "verified"
    reason = blocked or next((s["reason"] for s in (applies, gone) if s["status"] != PASSED), gone["reason"])
    return {
        "verified": status == "verified",
        "status": status,
        "reason": reason,
        "scanner": scanner,
        "steps": steps,
        "checked_at": datetime.now(UTC).isoformat(),
    }


def unchecked(scanner: str, reason: str, *, applies: str = NOT_CHECKED) -> dict[str, Any]:
    gone = _step(NOT_CHECKED, "The patch was not re-scanned")
    return record(_step(applies, reason), gone, scanner=scanner)


def _identity(finding: dict) -> tuple:
    rule = finding.get("rule_id") or finding.get("cve_id")
    category = finding.get("category")
    if str(finding.get("detected_by")).lower() == "semgrep":
        # Semgrep prefixes a local rule's id with its folder as seen from where it ran.
        category = str(category).rsplit(".", 1)[-1]
    if category in _GENERIC:
        return (category, rule or finding.get("title"))
    return (category or rule,)


def _same_weakness(finding: dict) -> Callable[[dict], bool]:
    family = canonical_cwe_family(str(finding.get("cwe") or finding.get("category") or ""))
    return lambda other: canonical_cwe_family(str(other.get("cwe") or other.get("category") or "")) == family


def _line(finding: dict) -> int:
    return int(finding.get("line_start") or finding.get("line") or 0)


def _moved_to(before: list[str], after: list[str], line: int) -> int | None:
    """Where an unchanged line ended up; None if the patch changed or removed it."""
    for tag, i1, i2, j1, _ in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
        if tag == "equal" and i1 <= line - 1 < i2:
            return j1 + (line - 1 - i1) + 1
    return None


def _only_untouched_others(
    reported: list[dict], fixed: dict, left: list[dict], texts: list[list[str]]
) -> bool:
    """Every remaining report must be another instance, on a line the patch left alone.

    Counting is not enough: a patch can rewrite the reported line, still vulnerable,
    and remove a different instance.
    """
    others = [f for f in reported if f is not fixed]
    untouched = Counter(_moved_to(texts[0], texts[1], _line(f)) for f in others)
    untouched.pop(None, None)
    return not Counter(map(_line, left)) - untouched


def _new_problem(before: list[dict], after: list[dict]) -> dict | None:
    extra = Counter(map(_identity, after)) - Counter(map(_identity, before))
    return next(
        (f for f in after if _identity(f) in extra and f.get("severity") not in ("low", "info")),
        None,
    )


def _on_rewritten_line(after: list[dict], texts: list[list[str]]) -> dict | None:
    """Any rule of this scanner still firing on a line the patch wrote: that line is not fixed.

    The rule id does not matter. A sibling rule that fired there before and still does
    adds nothing to the counts ``_new_problem`` compares.
    """
    kept: set[int] = set()
    for tag, _, _, j1, j2 in difflib.SequenceMatcher(None, texts[0], texts[1], autojunk=False).get_opcodes():
        if tag == "equal":
            kept.update(range(j1 + 1, j2 + 1))
    for found in after:
        last = max(_line(found), int(found.get("line_end") or 0))
        rewritten = any(line not in kept for line in range(_line(found), last + 1))
        if rewritten and found.get("severity") not in ("low", "info"):
            return found
    return None


def _texts(copies: tuple[Path, Path], rel: str) -> list[list[str]]:
    return [(copy / rel).read_text(encoding="utf-8", errors="replace").splitlines() for copy in copies]


async def _judge(
    scanner: str, finding: dict, matches: Callable[[dict], bool], copies: tuple[Path, Path], rel: str
) -> dict[str, str]:
    before = await fix_rescan.findings_in(scanner, copies[0], rel)
    reported = [f for f in before if matches(f)]
    near = [f for f in reported if abs(_line(f) - _line(finding)) <= _LINE_SLACK]
    if not near:
        why = f"{scanner} did not report this finding on the checked-out code, so its absence would prove nothing"
        return _step(NOT_CHECKED, why)
    target = min(near, key=lambda f: abs(_line(f) - _line(finding)))
    after = await fix_rescan.findings_in(scanner, copies[1], rel, resource=target.get("resource"))
    left = [f for f in after if matches(f)]
    texts = _texts(copies, rel)
    if not _only_untouched_others(reported, target, left, texts):
        return _step(FAILED, f"{scanner} still reports it on the patched file")
    if new := _new_problem(before, after):
        return _step(FAILED, f"The patch introduces a new finding: {str(new.get('title'))[:200]}")
    # Checkov reports a whole resource, so its other checks always span the line a patch wrote.
    if scanner.lower() != "checkov" and (still := _on_rewritten_line(after, texts)):
        why = f"{scanner} still reports a problem on a line the patch wrote: {str(still.get('title'))[:200]}"
        return _step(FAILED, why)
    return _step(PASSED, f"{scanner} no longer reports it on the patched file")


async def _rescan(finding: dict, scanners: list[str], copies: tuple[Path, Path], rel: str) -> dict:
    primary = scanners[0]
    identity = _identity({**finding, "detected_by": primary})
    result = await _judge(primary, finding, lambda f: _identity(f) == identity, copies, rel)
    for other in scanners[1:]:
        if result["status"] != PASSED:
            break
        result = await _judge(other, finding, _same_weakness(finding), copies, rel)
    return result


async def _finding_gone(finding: dict, scanners: list[str], copies: tuple[Path, Path], rel: str) -> dict:
    before, after = ("\n".join(lines) for lines in _texts(copies, rel))
    if adds_mute(before, after):
        return _step(FAILED, "The patch adds a comment that silences the scanner instead of fixing the code")
    valid_before = await asyncio.to_thread(fix_patch.parses, copies[0] / rel)
    valid_after = await asyncio.to_thread(fix_patch.parses, copies[1] / rel)
    if valid_before and valid_after is False:
        return _step(FAILED, "The patched file no longer parses")
    for copy in copies:
        await asyncio.to_thread(unmute, copy / rel)
    result = await _rescan(finding, scanners, copies, rel)
    if result["status"] == PASSED and valid_after is not True:
        kind = Path(rel).suffix or "this kind of"
        why = f"Whether the patched file still parses could not be checked for {kind} files"
        return _step(NOT_CHECKED, why)
    return result


async def verify_fix(finding: dict, checkout: str, diff: str) -> dict[str, Any]:
    """The verification record for ``diff`` against the finding's file in ``checkout``."""
    primary = str(finding.get("detected_by") or "an unknown scanner")
    scanners = [primary, *(s for s in finding.get("sources") or [] if str(s).lower() != primary.lower())]
    rel = str(finding.get("file_path") or "").lstrip("/")
    siblings = (".tf", ".tfvars") if primary.lower() == "checkov" else ()
    with tempfile.TemporaryDirectory(prefix="fkx-verify-") as work:
        try:
            copies = await asyncio.to_thread(
                fix_patch.build_copies, checkout, rel, diff, Path(work), siblings
            )
        except (fix_patch.PatchError, OSError) as exc:
            return unchecked(primary, str(exc), applies=FAILED)
        applies = _step(PASSED, "The patch applies to the checked-out code")
        try:
            gone = await _finding_gone(finding, scanners, copies, rel)
        except fix_rescan.NotChecked as exc:
            gone = _step(NOT_CHECKED, str(exc))
    return record(applies, gone, scanner=primary)
