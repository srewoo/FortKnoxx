"""What the access grid reports: merged findings, matrix observations and the suite summary."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from engines.api_testing.proof import ProofResult, ProofTest

_PARAM_NAME = re.compile(r"\{[^}]+\}")
_WRITE_METHODS = {"FK-BL005": "PUT", "FK-BL006": "DELETE"}
_READS = ("FK-BL001", "FK-BL002", "FK-BL003")
_KEEP = (
    " It could NOT be put back",
    " The application refused to delete",
)  # notes a merged copy must not lose


def observations(results: list[ProofResult]) -> list[dict[str, str]]:
    out = []
    for r in results:
        cell = r.test.cell
        if cell is None and r.test.test_id in _WRITE_METHODS:
            cell = (f"{_WRITE_METHODS[r.test.test_id]} {r.test.target}", "other_user")
        if cell is not None:
            out.append({"endpoint": cell[0], "role": cell[1], "outcome": r.outcome})
    return out


def merged(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One finding per test, route and outcome: the same flaw seen on six objects is still one flaw."""
    kept: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for finding in findings:
        route = _PARAM_NAME.sub("{id}", str(finding.get("file_path")).rstrip("/"))
        key = (
            str(finding.get("test_id")),
            route,
            str(finding.get("proof_outcome")),
            str(finding.get("method")),
        )
        first = kept.setdefault(key, finding)
        first["occurrences"] = first.get("occurrences", 0) + 1
        text = str(finding.get("description") or "")
        for note in (text[text.index(k) :] for k in _KEEP if first is not finding and k in text):
            if note not in first["description"]:
                first["description"] += note
    for finding in kept.values():
        if finding["occurrences"] > 1:
            finding["description"] += (
                f" Seen in {finding['occurrences']} test cases on this route (other objects or test users)."
            )
    # "A read may be open to everyone by design" is answered when the anonymous read of that route is itself proven.
    proven_open = {
        route for (test_id, route, outcome, _) in kept if (test_id, outcome) == ("FK-BL011", "confirmed")
    }
    return one_per_flaw(
        [
            f
            for (test_id, route, outcome, _), f in kept.items()
            if not (outcome == "informational" and test_id in _READS and route in proven_open)
        ]
    )


def one_per_flaw(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A route that takes PUT and PATCH without an ownership check has one flaw, not two."""
    kept: dict[tuple[str, str], dict[str, Any]] = {}
    out = []
    for finding in findings:
        if finding.get("test_id") != "FK-BL005":
            out.append(finding)
            continue
        route = _PARAM_NAME.sub("{id}", str(finding.get("file_path")).rstrip("/"))
        first = kept.setdefault((route, str(finding.get("proof_outcome"))), finding)
        if first is finding:
            out.append(finding)
        elif finding.get("method") not in first.get("methods", [first.get("method")]):
            both = [first.get("method"), finding.get("method")]
            first["methods"] = sorted(both, key=lambda m: m != "PUT")
            first["method"] = first["methods"][0]
            named = " and ".join(first["methods"])
            first["description"] += f" {named} are both accepted; one missing ownership check explains both."
    return out


def _listed(entries: list[dict[str, str]]) -> list[dict[str, str]]:
    """The same line once however many objects hit it."""
    unique = {tuple(e.values()): e for e in entries}
    return [unique[key] for key in sorted(unique)]


def _entries(results: list[ProofResult], keep: Callable[[ProofResult], bool]) -> list[dict[str, str]]:
    return [
        {"test_id": r.test.test_id, "target": r.test.target, "reason": r.reason} for r in results if keep(r)
    ]


def inconclusive(results: list[ProofResult], not_built: list[dict[str, str]]) -> list[dict[str, str]]:
    """Every test that ran and could not be decided, with why."""
    ran = _entries(results, lambda r: r.outcome == "inconclusive" and not r.test.errored)
    return _listed([*ran, *not_built])


def _left_by_tests(tests: list[ProofTest], created: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Changes a test could not put back, beside the objects the ledger could not delete."""
    restored = [
        {"method": t.method or "POST", "url": t.target, "object_id": None,
         "reason": "the scan could not undo what it changed"}
        for t in tests
        if t.left_data and not t.left_listed
    ]  # fmt: skip
    return [*created, *restored]


def _warnings(data: dict[str, Any], stopped: bool, unanswered: list[str], refused: int) -> list[str]:
    said = []
    if stopped:
        said.append("The scan was stopped before the access tests finished.")
    if data["tests_errored"]:
        said.append(f"{len(data['tests_errored'])} access tests could not be carried out.")
    if data["not_run"]:
        said.append(f"{len(data['not_run'])} access checks were not run; each is listed with its reason.")
    if unanswered:
        said.append(f"{len(unanswered)} discovery requests got no answer.")
    if refused:
        said.append(f"{refused} ids from the application cannot be used in a path and were not requested.")
    said += [f"{e['count']} {e['what']} were left out because of a limit." for e in data["left_out"]]
    said += [f"{e['count']} {e['what']} were not tried: a few stand for the rest." for e in data["sampled"]]
    if data["test_data_left_at"]:
        said.append(f"{len(data['test_data_left_at'])} test items may still be on the target.")
    return said


def summary(
    tests: list[ProofTest],
    findings: list[dict[str, Any]],
    results: list[ProofResult],
    not_built: list[dict[str, str]],
    *,
    left: list[dict[str, Any]],
    left_out: dict[str, int],
    unanswered: list[str],
    refused: int,
    stopped: bool,
    unbuilt: list[dict[str, str]],
    sampled: dict[str, int],
) -> dict[str, Any]:
    confirmed = sum(1 for f in findings if f.get("proof_outcome") == "confirmed")
    data = {
        "tests_run": len(results),
        "tests_skipped": sum(r.outcome == "skipped" for r in results),
        "confirmed": confirmed,
        "needs_review": len(findings) - confirmed,
        "inconclusive": inconclusive(results, not_built),
        "not_run": _listed(
            [*_entries(results, lambda r: r.outcome == "skipped" and not r.test.errored), *unbuilt]
        ),
        "tests_errored": _listed(_entries(results, lambda r: r.test.errored)),
        "left_out": [{"what": what, "count": count} for what, count in sorted(left_out.items())],
        "sampled": [{"what": what, "count": count} for what, count in sorted(sampled.items())],
        "test_data_left_at": _left_by_tests(tests, left),
    }
    data["warnings"] = _warnings(data, stopped, unanswered, refused)
    cut_short = stopped or unanswered or data["tests_errored"] or data["not_run"] or data["left_out"]
    data["status"] = "partial" if cut_short else "completed"
    if cut_short:
        data["reason"] = data["warnings"][0]
    return data


def guessable(leads: list[dict[str, Any]], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """FK-BL009: guessable ids are only a proven problem where a read or write flaw was proven too."""
    broken = {
        f.get("file_path", "").rsplit("/{", 1)[0]
        for f in findings
        if f.get("proof_outcome") == "confirmed" and f.get("test_id", "").startswith("FK-BL")
    }
    for lead in leads:
        if lead.get("collection") in broken:
            lead.update(proof_outcome="confirmed", runtime_verified=True)
            lead.pop("triage_tier", None)
    return leads


def note_unchecked(summary: dict[str, Any], unchecked: list[str]) -> None:
    """Test data nobody could look up is not reported as removed."""
    summary["canary_unchecked"] = unchecked
    if not unchecked:
        return
    why = "Some test data could not be checked for removal; see canary_unchecked."
    summary.setdefault("reason", why)
    summary.setdefault("warnings", []).append(why)
    if summary.get("status") in (None, "completed"):  # not clean while something is unaccounted for
        summary["status"] = "partial"
