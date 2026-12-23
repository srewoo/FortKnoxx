"""Labelled accuracy sets for what real scans got wrong: secrets, dependencies and Go code.

They run the production pipeline on recorded real scanner output, so a change
that hides true findings or lets false ones through fails the build.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from engines.triage.advisories import advisory_ids
from engines.triage.dataflow_gate import apply_dataflow_verification
from scanners.go_reachability import GoReachability
from scanners.snyk_deps import parse_output
from services.scan_aggregator import ScanAggregator
from services.scan_pipeline.collect import aggregate
from services.scan_pipeline.refine import refine

HERE = Path(__file__).parent
GO_SUITE = HERE.parents[2] / "benchmarks" / "datasets_local" / "go_suite"
RANDOM = "q7Zp9Lk2" + "Vx4Rt8Wm1Nc6"
FILL = {
    "{AWS}": "AKIA" + "Q3EGXK7ZP2MV8RTD",
    "{GITHUB}": "ghp_" + RANDOM + "Hj5Yb3Td0Gs8Ku6E",
    "{GITLAB}": "glpat" + "-" + RANDOM,
    "{STRIPE}": "sk_" + "live_" + RANDOM + "Aa1Bb2",
    "{PEM}": "PRIVATE" + " KEY",
    "{RANDOM}": RANDOM,
    # base64 of a font or image, with something like an AWS key id in it
    "{BLOB}": "d09GMgAB" * 200 + "+AKIA" + "Q3EGXK7ZP2MV8RTD/" + "A1b2C3d4" * 200,
}
SECRETS = json.loads((HERE / "secrets.json").read_text())["cases"]


def _ctx(path):
    return SimpleNamespace(repo_path=str(path), repo_id="r", report=None)


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    from api import deps

    monkeypatch.setattr(deps.state, "llm_orchestrator", None)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", SECRETS, ids=lambda c: f"{c['file']}:{c['line'][:40]}")
async def test_secrets(case, tmp_path):
    line = case["line"]
    for name, value in FILL.items():
        line = line.replace(name, value)
    (tmp_path / case["file"]).write_text(f"first\n{line}\n")
    raw = {"title": "Hard-coded credential", "description": "d", "severity": "critical", "cwe": "CWE-798"}
    found = {
        **raw,
        "file_path": case["file"],
        "line_start": 2,
        "line_end": 2,
        "detected_by": "horusec",
        "category": "Leaks",
    }
    out = await refine([{**found, "code_snippet": line}], _ctx(tmp_path), None)
    assert bool(out.vulnerabilities) == case["real"]
    if case["real"]:
        assert out.vulnerabilities[0]["severity"] == case["severity"]
    else:
        assert all(v["severity"] != "critical" for v in out.review_findings)


# Every advisory of the recorded module, checked by hand against vuln.go.dev.
DEPENDENCIES = {
    ("github.com/klauspost/compress", "CVE-2026-63209"),
    ("github.com/klauspost/compress", "CVE-2026-116591"),
    ("golang.org/x/text", "CVE-2021-38561"),
    ("golang.org/x/text", "CVE-2022-32149"),
    ("golang.org/x/text", "CVE-2026-56851"),
    ("golang.org/x/text", "CVE-2026-56852"),
}


def _recorded():
    data = json.loads((HERE / "go_dependencies.json").read_text())
    data["snyk"] = parse_output(data.pop("snyk_raw"))
    return data


async def _refined(results, tmp_path):
    aggregator = ScanAggregator(repo_id="r", scan_id="s")
    aggregate(aggregator, results)
    return await refine(aggregator.vulnerabilities, _ctx(tmp_path), None)


@pytest.mark.asyncio
async def test_dependencies_are_neither_lost_nor_repeated(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_REACHABILITY", "0")
    out = await _refined(_recorded(), tmp_path)
    found = [(v["package"], v["cve_id"]) for v in out.vulnerabilities]
    assert sorted(found) == sorted(DEPENDENCIES)
    assert all(v["severity"] == "high" and v["file_path"] == "go.mod" for v in out.vulnerabilities)
    parse = next(v for v in out.vulnerabilities if v["cve_id"] == "CVE-2021-38561")
    assert parse["detected_by_scanners"] == ["Grype", "OSV-Scanner", "snyk", "Trivy"]
    # The standard library is one thing to check, not one vulnerability per advisory.
    assert [v["package"] for v in out.review_findings] == ["stdlib"]


@pytest.mark.asyncio
@pytest.mark.parametrize("scanner", ["trivy", "grype", "osv_scanner"])
async def test_one_scanner_alone_loses_nothing(scanner, tmp_path, monkeypatch):
    monkeypatch.setenv("FORTKNOXX_REACHABILITY", "0")
    out = await _refined({scanner: _recorded()[scanner]}, tmp_path)
    assert len(out.vulnerabilities) == len(DEPENDENCIES)


@pytest.mark.asyncio
@pytest.mark.parametrize(("complete", "confirmed"), [(True, 1), (False, 6)])
async def test_only_called_dependencies_are_confirmed(complete, confirmed, tmp_path, monkeypatch):
    from scanners import go_reachability

    module = "golang.org/x/text"
    known = {(i, p) for v in _recorded()["osv_scanner"] for i in advisory_ids(v) for p in [v["package"]]}
    result = GoReachability(
        called={("GO-2021-0113", module)},
        known={k for k in known if k[0].startswith("GO-")},
        aliases={
            a: i
            for v in _recorded()["osv_scanner"]
            for a in advisory_ids(v)
            for i in advisory_ids(v)
            if i[:3] == "GO-"
        },
        modules={module, "github.com/klauspost/compress"},
        complete=complete,
    )

    async def analyse(_):
        return result

    monkeypatch.setattr(go_reachability, "analyse", analyse)
    out = await _refined(_recorded(), tmp_path)
    assert len(out.vulnerabilities) == confirmed
    assert "CVE-2021-38561" in {v["cve_id"] for v in out.vulnerabilities if v["reachable"]}


KNOWN_FALSE_ALARMS = {
    "web/xss_template_good.go",
}


def test_go_code_precision_and_recall():
    """gosec + Semgrep on benchmarks/datasets_local/go_suite, after the dataflow verifier."""
    labels = {c["file"]: c for c in json.loads((GO_SUITE / "labels.json").read_text())}
    rows = [
        {**r, "file_path": r["file"], "line_start": r["line"], "line_end": r.get("end_line")}
        for r in json.loads((HERE / "go_code_findings.json").read_text())
        if r["file"] in labels and r["cwe"] == labels[r["file"]]["cwe"]
    ]
    kept, _, _ = apply_dataflow_verification(rows, str(GO_SUITE))
    hit = {k["file"] for k in kept}
    raw = {r["file"] for r in rows}
    real = {f for f, c in labels.items() if c["is_vulnerable"]}
    assert raw & real == hit & real, "the verifier dropped a real vulnerability"
    # A ratchet: these guards are real, but the verifier can't prove them yet. Remove, never add.
    assert hit - real <= KNOWN_FALSE_ALARMS
    assert len(hit & real) == 22  # all of them
