"""What was tested and what was not, one row per check that the scan recorded.

No row ever reads "passed" or "secure". The best a row can say is "Tested,
nothing found", and only when a test of that check was decided and the target
was still answering. A check with no record is "Not tested", never a pass.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from reporting.test_report.model import STATUS_TEXT, Area, ReportFinding

# Tools whose requests FortKnoxx does not see: a quiet run is all that is known.
_TOOLS = ("zap", "nuclei", "schemathesis")
_RAN = ("completed", "success", "passed")
_INJECTION_TITLES = {
    "sqli": "SQL injection", "cmd": "Command injection", "ssrf": "Server-side request forgery",
    "xxe": "XML external entities", "ssti": "Template injection", "path_traversal": "Path traversal",
    "open_redirect": "Open redirect", "xss": "Reflected cross-site scripting",
}  # fmt: skip
_INJECTION_IDS = {
    "FK-INJ00": "sqli", "FK-INJ01": "cmd", "FK-INJ02": "ssrf", "FK-INJ03": "xxe", "FK-INJ04": "ssti",
    "FK-INJ05": "path_traversal", "FK-INJ06": "open_redirect", "FK-INJ07": "xss",
}  # fmt: skip


def _area(area_id: str, title: str, status: str, refs: list[str] | None = None, **more: Any) -> Area:
    return Area(id=area_id, title=title, status=status, status_text=STATUS_TEXT[status],  # type: ignore[arg-type]
                finding_refs=refs or [], **more)  # fmt: skip


def area_of(finding: ReportFinding) -> str:
    """The row a finding belongs to."""
    check = (finding.check_id or "").upper()
    if check.startswith("FK-INJ"):
        return f"injection:{_INJECTION_IDS.get(check[:8], 'other')}"
    if check.startswith("FK-"):
        return "accesssuite"
    return f"scanner:{(finding.scanner or 'unknown').lower()}"


def _same_scanner(area: str, run: str) -> bool:
    """A finding's scanner and a run's name are spelt differently ("zap_dast", "ZAP")."""
    if not area.startswith("scanner:"):
        return False
    scanner = "".join(ch for ch in area[8:] if ch.isalnum())
    plain = "".join(ch for ch in run if ch.isalnum())
    return bool(scanner) and bool(plain) and (plain in scanner or scanner in plain)


def _with_findings(refs: list[ReportFinding]) -> str | None:
    if any(f.finding_class == "proven" for f in refs):
        return "finding_proven"
    return "finding_reported" if refs else None


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _not_run(run: Mapping[str, Any]) -> Area:
    status = str(run.get("status") or "unknown").lower()
    why = str(run.get("error") or run.get("reason") or "no reason was recorded")[:500]
    code = {"failed": "tool_failed", "partial": "run_stopped", "timed_out": "run_stopped",
            "skipped": "check_disabled", "not_run": "check_disabled"}.get(status, "not_recorded")  # fmt: skip
    name = str(run.get("name") or "unknown")
    if status == "partial":
        return _area(name.lower(), name, "inconclusive", reason_code=code, reason=why)
    return _area(name.lower(), name, "not_tested", reason_code=code, reason=why)


def _access(run: Mapping[str, Any], summary: Mapping[str, Any] | None, refs: list[ReportFinding],
            target_lost: bool) -> Area:  # fmt: skip
    """The access suite keeps a record per test, so a decided negative can be counted."""
    if found := _with_findings(refs):
        return _area("accesssuite", "Access control tests", found, [f.ref for f in refs])
    if not isinstance(summary, Mapping):
        return _area("accesssuite", "Access control tests", "not_tested", reason_code="not_recorded",
                     reason="the scan stored no record of its access tests")  # fmt: skip
    if summary.get("skipped") or str(summary.get("status") or "") == "skipped":
        return _area("accesssuite", "Access control tests", "not_tested", reason_code="no_identities",
                     reason=str(summary.get("reason") or summary.get("skipped"))[:500])  # fmt: skip
    ran = _int(summary.get("tests_run"))
    undecided = sum(len(summary.get(k) or []) for k in ("inconclusive", "not_run", "tests_errored"))
    decided = max(0, ran - undecided)
    if target_lost or decided == 0 or str(run.get("status")).lower() not in _RAN:
        why = "the target stopped answering during the run" if target_lost else "no test reached a decision"
        return _area("accesssuite", "Access control tests", "inconclusive", extent=f"{decided} of {ran} decided",
                     reason_code="target_lost" if target_lost else "run_stopped", reason=why)  # fmt: skip
    return _area("accesssuite", "Access control tests", "tested_nothing_found",
                 extent=f"{decided} of {ran} test cases decided")  # fmt: skip


def _injection(block: Mapping[str, Any] | None, by_area: dict[str, list[ReportFinding]],
               target_lost: bool) -> list[Area]:  # fmt: skip
    if not isinstance(block, Mapping):
        return []
    classes = block.get("classes")
    if not isinstance(classes, Mapping):
        return [_area("injection", "Injection proofs", "not_tested", reason_code="check_disabled",
                      reason=str(block.get("reason") or "not recorded")[:500])]  # fmt: skip
    rows = []
    for name, c in classes.items():
        key, title = f"injection:{name}", _INJECTION_TITLES.get(str(name), str(name)[:60])
        refs = by_area.get(key, [])
        tests, undecided = _int(c.get("tests")), _int(c.get("undecided")) + _int(c.get("not_started"))
        if found := _with_findings(refs):
            rows.append(_area(key, title, found, [f.ref for f in refs]))
        elif str(c.get("status")) == "not_run" or tests == 0:
            rows.append(_area(key, title, "not_tested", reason_code="check_disabled",
                              reason=str(c.get("reason") or "no input was tested")[:500]))  # fmt: skip
        elif target_lost or _int(c.get("refused")) == 0:
            rows.append(_area(key, title, "inconclusive", extent=f"0 of {tests} decided",
                              reason_code="target_lost" if target_lost else "run_stopped",
                              reason="no test of this class reached a decision"))  # fmt: skip
        else:
            rows.append(_area(key, title, "tested_nothing_found",
                              extent=f"{tests - undecided} of {tests} test cases decided, on the inputs the "
                                     f"scan knew ({_int(c.get('inputs'))})"))  # fmt: skip
    return rows


def _agent(record: Mapping[str, Any] | None, by_area: dict[str, list[ReportFinding]]) -> list[Area]:
    cov = record.get("coverage") if isinstance(record, Mapping) else None
    if not isinstance(cov, Mapping):
        return []
    refs = by_area.get("accesssuite", [])
    cells, decided = _int(cov.get("cells")), _int(cov.get("decided"))
    extent = f"{decided} of {cells} checks decided; {len(cov.get('waived_cells') or [])} waived by the agent"
    title = "Access checks chosen by the agent"
    if found := _with_findings(refs):
        rows = [_area("agent", title, found, [f.ref for f in refs], extent=extent)]
    elif decided == 0:
        rows = [_area("agent", title, "inconclusive", extent=extent, reason_code="run_stopped",
                      reason="no check reached a result")]  # fmt: skip
    else:
        rows = [_area("agent", title, "tested_nothing_found", extent=extent)]
    return rows + _agent_injection(record.get("injection"), by_area)  # type: ignore[union-attr]


def _agent_injection(block: Any, by_area: dict[str, list[ReportFinding]]) -> list[Area]:
    """Injection tests of an agent run cover only the inputs the model chose; the extent says so."""
    if not isinstance(block, Mapping):
        return []
    rows = []
    for name in block.get("classes") or []:
        key, title = f"injection:{name}", _INJECTION_TITLES.get(str(name), str(name)[:60])
        tally = (block.get("by_class") or {}).get(name) or {}
        refs, tests = by_area.get(key, []), sum(_int(v) for v in tally.values())
        extent = f"{tests} tests, only on inputs the agent chose"
        if found := _with_findings(refs):
            rows.append(_area(key, title, found, [f.ref for f in refs], extent=extent))
        elif tests == 0:
            rows.append(_area(key, title, "not_tested", reason_code="run_stopped",
                              reason="the run was started with this class and tested no input for it"))  # fmt: skip
        elif _int(tally.get("not_vulnerable")) == 0:
            rows.append(_area(key, title, "inconclusive", extent=extent, reason_code="run_stopped",
                              reason="no test of this class reached a decision"))  # fmt: skip
        else:
            rows.append(_area(key, title, "tested_nothing_found", extent=extent))
    return rows


def build_coverage(
    kind: str, runs: list[Mapping[str, Any]], findings: list[ReportFinding], *,
    access: Mapping[str, Any] | None = None, injection: Mapping[str, Any] | None = None,
    agent: Mapping[str, Any] | None = None,
) -> list[Area]:  # fmt: skip
    by_area: dict[str, list[ReportFinding]] = {}
    for finding in findings:
        if finding.finding_class != "needs_review" or finding.check_id:
            by_area.setdefault(area_of(finding), []).append(finding)
    target_lost = any(
        str(r.get("name")) == "Target" and str(r.get("status")).lower() not in _RAN for r in runs
    )
    rows: list[Area] = []
    for run in runs:
        name = str(run.get("name") or "unknown")
        key = name.lower()
        if name in ("Target", "Scan", "InjectionProofs"):
            continue
        if key == "accesssuite":
            rows.append(_access(run, access, by_area.get("accesssuite", []), target_lost))
            continue
        refs = [f for area, found in by_area.items() if _same_scanner(area, key) for f in found]
        if str(run.get("status") or "").lower() not in _RAN:
            rows.append(_not_run(run))
        elif found := _with_findings(refs):
            rows.append(_area(key, name, "finding_reported" if kind == "repository" else found,
                              [f.ref for f in refs]))  # fmt: skip
        elif target_lost and kind != "repository":
            rows.append(_area(key, name, "inconclusive", reason_code="target_lost",
                              reason="the target stopped answering during the run"))  # fmt: skip
        else:
            rows.append(_area(key, name, "tool_ran_no_alert",
                              extent="without login" if any(t in key for t in _TOOLS) else None))  # fmt: skip
    rows += _injection(injection, by_area, target_lost)
    rows += _agent(agent, by_area) if kind == "agent" else []
    if kind == "repository":
        rows.append(_area("running-application", "Running application", "not_tested", reason_code="static_scan",
                          reason="No running application was tested; this scan read the code only"))  # fmt: skip
    return rows
