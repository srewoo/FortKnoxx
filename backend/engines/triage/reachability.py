"""Mark vulnerable Go dependencies as called or not called by the scanned code.

A vulnerability in a function that is never called can't be exploited through
this code, so it goes to "needs review". Without a complete analysis nothing is
demoted: the finding simply stays "unknown".
"""

from __future__ import annotations

from typing import Any

from scanners.go_reachability import GoReachability

from .advisories import GO_STDLIB, advisory_ids, is_dependency, package_of

NOT_CALLED = "your code never calls the vulnerable function (govulncheck)"
NOT_BUILT = "the package is listed but not compiled into your code"


def _verdict(finding: dict[str, Any], result: GoReachability) -> tuple[bool | None, str]:
    name = package_of(finding)[0]
    ids = {result.aliases.get(i, i) for i in advisory_ids(finding)}
    related = lambda module: module == name or name.startswith(module + "/")  # noqa: E731
    if any(i in ids and related(module.lower()) for i, module in result.called):
        return True, "called"
    if not result.complete:
        return None, "unknown"
    if not any(related(module.lower()) for module in result.modules):
        return False, NOT_BUILT
    if any(i in ids and related(module.lower()) for i, module in result.known):
        return False, NOT_CALLED
    return None, "unknown"


def apply_go_reachability(findings: list[dict[str, Any]], result: GoReachability | None) -> dict[str, int]:
    """Set ``reachable`` in place; returns counts for the scan record."""
    counts = {"called": 0, "not_called": 0, "unknown": 0}
    if result is None:
        return counts
    for finding in findings:
        name = package_of(finding)[0] if is_dependency(finding) else ""
        is_go = str(finding.get("file_path") or "").endswith(("go.mod", "go.sum"))
        if not name or name == GO_STDLIB or not is_go:
            continue
        reachable, why = _verdict(finding, result)
        finding["reachable"] = reachable
        counts["unknown" if reachable is None else "called" if reachable else "not_called"] += 1
        if reachable is False:
            finding["review_hint"] = why
    return counts
