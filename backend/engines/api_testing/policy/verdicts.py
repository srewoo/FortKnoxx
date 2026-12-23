"""Verdicts FKX-POL-001/002/003 from intended policy x live results, plus static leads."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .match import ANONYMOUS, finding_kind, is_confirmed, is_sample_file, method_ok, norm_role, policies_for
from .model import Evidence, IntendedPolicy, evidence_dicts

Matrix = Mapping[tuple[str, str, str], str]
_ADMINISH = frozenset({"admin", "administrator", "superuser", "root", "owner"})
_BASE: dict[str, Any] = {
    "category": "Access Control Policy",
    "owasp_category": "A01:2021 - Broken Access Control",
    "detected_by": "FortKnoxx Intended-Policy",
}


def _live_ref(f: Mapping[str, object]) -> dict[str, object]:
    return {k: f.get(k) for k in ("id", "test_id", "file_path", "method", "severity") if f.get(k) is not None}


def _where(p: IntendedPolicy, prefer: tuple[str, ...]) -> Evidence:
    for ev in p.evidence_of(*prefer):
        return ev
    return Evidence(p.route.file, p.route.line, f"{p.route.method} {p.route.template}", "guard")


def _finding(rule: str, title: str, sev: str, p: IntendedPolicy, where: Evidence, **extra: Any) -> dict[str, Any]:
    return {
        **_BASE, "title": title, "test_id": rule, "rule_id": rule, "severity": sev,
        "file_path": where.file, "line_start": where.line, "line_end": where.line,
        "url": p.route.template, "method": p.route.method, "framework": p.route.framework,
        "code_evidence": evidence_dicts(list(p.evidence) or [where]),
        "intended_policy": {"requires_auth": p.requires_auth, "roles": list(p.roles),
                            "ownership_check": p.ownership_check, "handler_found": p.handler_found},
        **extra,
    }


def _classify(p: IntendedPolicy, kind: str) -> str | None:
    """``missing`` / ``broken`` / None (policy unknown, no verdict)."""
    if kind == "object":
        return "broken" if (p.ownership_check or p.roles) else "missing" if p.handler_found else None
    if kind == "function":
        return "broken" if p.roles else "missing" if p.handler_found or p.requires_auth else None
    return "broken" if p.requires_auth else "missing" if p.handler_found else None


_TITLES = {
    ("missing", "object"): "Missing ownership check: object reachable by another user",
    ("missing", "function"): "Missing role restriction: privileged function reachable by a normal user",
    ("missing", "anonymous"): "Missing authentication check: route reachable anonymously",
    ("broken", "object"): "Broken ownership check: declared check does not stop cross-user access",
    ("broken", "function"): "Broken role check: declared restriction does not stop access",
    ("broken", "anonymous"): "Broken authentication check: declared guard does not stop anonymous access",
}


def _live_verdicts(policies: list[IntendedPolicy], live: Iterable[Mapping[str, object]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str, str, str, int], list[Mapping[str, object]]] = {}
    chosen: dict[tuple[str, str, str, str, int], IntendedPolicy] = {}
    for f in live:
        kind = finding_kind(str(f.get("test_id") or f.get("rule_id") or ""))
        if kind is None or not is_confirmed(f):
            continue
        hit = policies_for(policies, str(f.get("method") or "") or None, str(f.get("file_path") or f.get("url") or ""))
        if not hit:
            continue
        verdict = _classify(hit[0], kind)
        if verdict is None:
            continue
        p = hit[0]
        key = (verdict, kind, p.route.method, p.route.template, p.route.line)
        grouped.setdefault(key, []).append(f)
        chosen[key] = p
    out = []
    for key, findings in grouped.items():
        verdict, kind = key[0], key[1]
        p = chosen[key]
        rule = "FKX-POL-001" if verdict == "missing" else "FKX-POL-002"
        where = _where(p, ("ownership", "role", "guard")) if verdict == "broken" else Evidence(
            p.route.file, p.route.line, f"{p.route.method} {p.route.template}", "guard")
        out.append(_finding(
            rule, _TITLES[(verdict, kind)], "high", p, where, runtime_verified=True, proof_outcome="confirmed",
            policy_verdict=verdict, live_findings=[_live_ref(f) for f in findings],
            cwe=next((f["cwe"] for f in findings if f.get("cwe")), None),  # the same weakness, seen in the code
            description=_describe(verdict, kind, p, findings),
        ))
    return out


def _describe(verdict: str, kind: str, p: IntendedPolicy, findings: list[Mapping[str, object]]) -> str:
    ids = ", ".join(sorted({str(f.get("test_id")) for f in findings}))
    code = f"{p.route.file}:{p.route.line}"
    if verdict == "missing":
        return (f"{p.route.method} {p.route.template} ({code}) declares no matching check in code, and live "
                f"test(s) {ids} confirmed unauthorised access. Add the missing check at the handler.")
    return (f"{p.route.method} {p.route.template} ({code}) declares a check, yet live test(s) {ids} still cross it: "
            "the check exists but does not work (wrong parameter compared, check after the action, or an alternate path).")


def _cells(matrix: Matrix, p: IntendedPolicy) -> list[tuple[str, str]]:
    out = []
    for (method, template, role), state in matrix.items():
        if method_ok(p.route.method, method) and policies_for([p], method, template):
            out.append((norm_role(role), state))
    return out


def _matrix_verdicts(policies: list[IntendedPolicy], matrix: Matrix) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in policies:
        cells = dict(_cells(matrix, p))
        if not cells:
            continue
        anon = next((s for r, s in cells.items() if r in ANONYMOUS), None)
        reached = sorted(r for r, s in cells.items() if s in ("allowed", "own_only") and r not in ANONYMOUS)
        if anon == "allowed" and p.requires_auth:
            out.append(_undeclared(p, "Undeclared access: anonymous reaches a route that declares authentication",
                                   "medium", ("guard",), ["anonymous"], cells))
        wrong = [r for r in reached if p.roles and r not in p.roles and r not in _ADMINISH]
        if wrong:
            out.append(_undeclared(p, f"Undeclared access: role(s) {', '.join(wrong)} reach a route restricted to "
                                      f"{', '.join(p.roles)}", "medium", ("role",), wrong, cells))
        silent = p.declares_nothing and (anon == "denied" or "own_only" in cells.values())
        if silent:
            out.append(_undeclared(p, "Undeclared policy: runtime enforces access control the code does not declare",
                                   "info", ("guard",), [], cells, tier="needs_review"))
    return out


def _undeclared(p: IntendedPolicy, title: str, sev: str, prefer: tuple[str, ...], roles: list[str],
                cells: dict[str, str], tier: str | None = None) -> dict[str, Any]:
    extra: dict[str, Any] = {"policy_verdict": "undeclared", "runtime_verified": True,
                             "access_matrix": dict(sorted(cells.items())), "roles_reaching": roles}
    if tier:
        extra["triage_tier"] = tier
    return _finding("FKX-POL-003", title, sev, p, _where(p, prefer), proof_outcome="confirmed", **extra,
                    description=f"{p.route.method} {p.route.template}: {title}. Matrix: {extra['access_matrix']}.")


def policy_verdicts(policies: Iterable[IntendedPolicy], live_findings: Iterable[Mapping[str, object]] = (),
                    access_matrix: Matrix | None = None) -> list[dict[str, Any]]:
    """FKX-POL-001/002 from confirmed live BOLA/BFLA findings; FKX-POL-003 from the access matrix."""
    pols = list(policies)
    out = _live_verdicts(pols, live_findings)
    if access_matrix:
        out.extend(_matrix_verdicts(pols, access_matrix))
    return out


def _without_sample_copies(policies: Iterable[IntendedPolicy]) -> list[IntendedPolicy]:
    """Leave out a sample file's copy of a route that running code also registers; keep one if only samples have it.

    The same route in two running files stays twice: in a monorepo those are two services.
    """
    grouped: dict[tuple[str, str], list[IntendedPolicy]] = {}
    for p in policies:
        grouped.setdefault((p.route.method, p.route.template), []).append(p)
    out: list[IntendedPolicy] = []
    for copies in grouped.values():
        out += [p for p in copies if not is_sample_file(p.route.file)] or copies[:1]
    return out


def static_leads(policies: Iterable[IntendedPolicy], refuted: Iterable[tuple[str, str]] = ()) -> list[dict[str, Any]]:
    """``needs_review`` leads: ID-bearing routes with no visible ownership check or role restriction.

    ``refuted`` holds (method, template) pairs a live test tried and could not exploit; those
    leads stay in the output marked ``refuted`` rather than being deleted.
    """
    dead = {(m.upper(), t) for m, t in refuted}
    out = []
    for p in _without_sample_copies(policies):
        if not p.id_params or p.ownership_check or p.roles:
            continue
        note = "; ".join(p.notes)
        where = Evidence(p.route.file, p.route.line, f"{p.route.method} {p.route.template}", "guard")
        state = "refuted" if p.key in dead else "static_lead"
        auth = {True: "authentication only", False: "explicitly public", None: "no visible authentication"}[p.requires_auth]
        out.append(_finding(
            "FKX-POL-001", "Possible missing access check (static lead)", "low", p, where,
            category="policy-gap", triage_tier="needs_review", runtime_verified=False, proof_outcome=state,
            policy_verdict="lead", id_params=list(p.id_params),
            description=(f"{p.route.method} {p.route.template} takes {', '.join(p.id_params)} but the code shows "
                         f"no ownership filter or role restriction ({auth}). {note}".strip()),
        ))
    return out
