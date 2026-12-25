"""Score a live-scan run against the DAST ground truth (task 3.7).

    python -m benchmarks.dast.score --app juice_shop --findings run.json

Strict on purpose:

* recall counts a case only for a main-list finding on the *same method and
  path* with a matching test id or CWE, so one generic hit can't credit many;
* precision covers the whole main list (every tool), after collapsing
  duplicates of the same weakness on the same route. Anything the ground
  truth doesn't vouch for is ``unmatched`` and counts against precision;
* hardening findings (headers, cookie flags) are shown separately;
* ``precision_strict`` is that main-list figure. It is not the SAST harness's
  strict precision, which counts everything: ``precision_all_findings`` is;
* ``precision_all_findings`` also counts the needs-review and unproven
  findings, so moving a doubtful finding off the main list cannot raise it;
* answer-key entries with route ``*`` accept any address. They are listed in
  ``wildcard_entries``, the cases they credited in ``hit_by_wildcard``, and
  ``precision_without_wildcards`` is the main-list figure without them.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

HERE = Path(__file__).resolve().parent
_ID_SEGMENT = re.compile(r"^(?:\{[^}]*\}|:\w+|\d+|[0-9a-fA-F-]{24,36})$")


def load_truth(app: str) -> dict[str, Any]:
    doc = yaml.safe_load((HERE / "ground_truth.yaml").read_text())
    if app not in doc:
        raise SystemExit(f"unknown app '{app}'; known: {', '.join(doc)}")
    return doc[app]


def on_main_list(f: dict[str, Any]) -> bool:
    return (
        f.get("triage_tier") != "needs_review"
        and f.get("proof_outcome") in (None, "confirmed")
        and f.get("runtime_verified") is not False
    )


def _norm_path(value: str) -> str:
    path = urlparse(value).path if "://" in value else value.split("?", 1)[0]
    parts = ["{}" if _ID_SEGMENT.match(p) else p for p in path.strip("/").split("/")]
    return "/" + "/".join(parts)


def finding_route(f: dict[str, Any]) -> tuple[str, str]:
    raw = str(f.get("file_path") or f.get("url") or "").strip()
    if f.get("url") and not raw.startswith("/") and "://" not in raw:
        raw = str(f["url"]).strip()  # located in a source file, but it names the route it is about
    method = str(f.get("method") or "").upper()
    head, _, tail = raw.partition(" ")
    if tail and head.isupper():
        method, raw = method or head, tail
    return method, _norm_path(raw)


def _route_matches(route: str, f: dict[str, Any]) -> bool:
    if route == "*":
        return True
    want_method, _, want_path = route.partition(" ")
    method, path = finding_route(f)
    if method and method not in ("ANY", want_method):  # a framework route that takes every method is "ANY"
        return False
    want = _norm_path(want_path).split("/")
    got = path.split("/")
    # A template parameter matches any concrete value (names, titles, slugs).
    return len(want) == len(got) and all(w == "{}" or w == g for w, g in zip(want, got, strict=True))


def _cwe(f: dict[str, Any]) -> str:
    match = re.search(r"\d+", str(f.get("cwe") or ""))
    return f"CWE-{match.group()}" if match else ""


def matches(case: dict[str, Any], f: dict[str, Any]) -> bool:
    known = f.get("test_id") in (case.get("maps_to") or []) or _cwe(f) in (case.get("cwe") or [])
    return known and _route_matches(case["route"], f)


def _dedupe(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[tuple, dict[str, Any]] = {}
    for f in findings:
        seen.setdefault((*finding_route(f), _cwe(f) or f.get("title")), f)
    return list(seen.values())


def _label(f: dict[str, Any], truth: dict[str, Any]) -> str:
    cases = truth.get("tier_a", []) + truth.get("tier_b", []) + truth.get("also_true", [])
    if any(matches(c, f) for c in cases):
        return "true"
    return "hardening" if _cwe(f) in truth.get("hardening", {}).get("cwe", []) else "unmatched"


_SECTIONS = ("tier_a", "tier_b", "also_true")


def _share_true(findings: list[dict[str, Any]], truth: dict[str, Any]) -> float | None:
    unique = _dedupe(findings)
    true = sum(1 for f in unique if _label(f, truth) == "true")
    return round(true / len(unique), 3) if unique else None


def _wildcards(truth: dict[str, Any]) -> list[str]:
    return [
        str(c.get("id") or "/".join(c.get("cwe") or []))
        for section in _SECTIONS
        for c in truth.get(section, [])
        if c["route"] == "*"
    ]


def _without_wildcards(truth: dict[str, Any]) -> dict[str, Any]:
    return truth | {s: [c for c in truth.get(s, []) if c["route"] != "*"] for s in _SECTIONS}


def _recall(cases: list[dict[str, Any]], findings: list[dict[str, Any]]) -> dict[str, Any]:
    hit = [c["id"] for c in cases if any(matches(c, f) for f in findings)]
    return {
        "score": f"{len(hit)}/{len(cases)}",
        "hit": hit,
        "missed": [c["id"] for c in cases if c["id"] not in hit],
        "hit_by_wildcard": [c["id"] for c in cases if c["route"] == "*" and c["id"] in hit],
    }


def score(app: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    truth = load_truth(app)
    main = [f for f in findings if on_main_list(f)]
    unique = _dedupe(main)
    labels = [(f, _label(f, truth)) for f in unique]
    count = {k: sum(1 for _, lab in labels if lab == k) for k in ("true", "hardening", "unmatched")}
    total = len(unique)
    return {
        "app": app,
        "held_out": bool(truth.get("held_out")),
        "tier_a": _recall(truth.get("tier_a", []), main),
        "tier_b": _recall(truth.get("tier_b", []), main),
        "main_list": {"findings": len(main), "distinct": total, **count},
        "precision_strict": round(count["true"] / total, 3) if total else None,
        "precision_with_hardening": round((count["true"] + count["hardening"]) / total, 3) if total else None,
        "precision_all_findings": _share_true(findings, truth),
        "precision_without_wildcards": _share_true(main, _without_wildcards(truth)),
        "wildcard_entries": _wildcards(truth),
        "unmatched": [
            f"{' '.join(finding_route(f)).strip()} | {_cwe(f)} | {f.get('detected_by', '')}: {f.get('title', '')}"
            for f, lab in labels
            if lab == "unmatched"
        ],
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--findings", required=True, help="scan findings JSON (array, or {findings:[...]})")
    args = ap.parse_args()
    data = json.loads(Path(args.findings).read_text())
    findings = data.get("findings", data) if isinstance(data, dict) else data
    print(json.dumps(score(args.app, findings), indent=2))


if __name__ == "__main__":
    main()
