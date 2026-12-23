"""Recognising the same problem across scanners, without merging different ones."""

from __future__ import annotations

import pytest

from engines.triage.advisories import fold_go_stdlib, merge_dependencies
from engines.triage.identity import finding_identity
from engines.triage.merge import merge_same_line
from scanners.snyk_deps import parse_output
from services.finding_paths import relative_path
from services.scoring import security_score_for
from utils.false_positive_filter import filter_false_positives


def _dep(scanner, package, ids, version="1.0.0", severity="medium", **extra):
    base = {"detected_by": scanner, "package": package, "installed_version": version, "advisory_ids": ids}
    return {**base, "severity": severity, "category": "vulnerable-dependency", "title": f"{package} bug",
            "description": "", "file_path": "go.mod", "line_start": 0, **extra}  # fmt: skip


def test_two_vulnerabilities_in_one_manifest_stay_two_findings():
    found = [_dep("Grype", "a", ["CVE-2026-1111"]), _dep("Grype", "b", ["CVE-2026-2222"])]
    assert len(filter_false_positives(merge_dependencies(found))) == 2


def test_ids_are_joined_through_any_alias():
    merged = merge_dependencies(
        [
            _dep("Trivy", "a", ["CVE-2026-1111"], version="v1.0.0", severity="high"),
            _dep("Grype", "a", ["GO-2026-7"]),
            _dep("OSV", "a", ["GO-2026-7", "CVE-2026-1111"], severity="critical"),
        ]
    )
    assert len(merged) == 1
    assert (merged[0]["cve_id"], merged[0]["severity"]) == ("CVE-2026-1111", "critical")
    assert merged[0]["detected_by_scanners"] == ["Grype", "OSV", "Trivy"]


@pytest.mark.parametrize(
    "other",
    [
        _dep("Grype", "b", ["CVE-2026-1111"]),  # one advisory, two packages: two upgrades
        _dep("Grype", "a", ["CVE-2026-1111"], version="2.0.0"),
        _dep("Grype", "a", ["CVE-2026-2222"]),
        _dep("Grype", "ab", ["CVE-2026-1111"]),  # a name prefix isn't a sub-package
        _dep("snyk", "a", []),
    ],
)
def test_different_problems_are_not_merged(other):
    assert len(merge_dependencies([_dep("Trivy", "a", ["CVE-2026-1111"]), other])) == 2


def test_go_subpackage_matches_its_module():
    merged = merge_dependencies(
        [_dep("Trivy", "x.io/otel", ["CVE-2026-1111"]), _dep("snyk", "x.io/otel/baggage", ["CVE-2026-1111"])]
    )
    assert [m["package"] for m in merged] == ["x.io/otel"]


def test_title_names_the_package():
    titles = [
        merge_dependencies([_dep("Trivy", "a.io/b", ["CVE-2026-1111"], title=t)])[0]["title"]
        for t in ("Crash", "a.io/b crash")
    ]
    assert titles == ["a.io/b: Crash", "a.io/b crash"]


def test_go_stdlib_becomes_one_thing_to_check():
    std = [_dep("OSV", "stdlib", [f"CVE-2026-{n}"], version="1.26.0") for n in (1111, 2222)]
    folded = fold_go_stdlib([_dep("OSV", "a", ["CVE-2026-3333"]), *std])
    assert [f["package"] for f in folded] == ["a", "stdlib"]
    assert "2 known vulnerabilities" in folded[1]["title"] and folded[1]["review_hint"]


def _code(scanner, cwe, line=5, **extra):
    return {
        "detected_by": scanner,
        "cwe": cwe,
        "line_start": line,
        "file_path": "a.go",
        "severity": "medium",
        "title": scanner,
        **extra,
    }


@pytest.mark.parametrize(
    ("second", "count"),
    [
        (_code("Semgrep", "CWE-89"), 1),
        (_code("Semgrep", "CWE-89", line=6), 2),
        (_code("Semgrep", "CWE-79"), 2),
        (_code("gosec", "CWE-89"), 2),  # one scanner, two rules
        (_code("Semgrep", None), 2),
    ],
)
def test_same_line_merging(second, count):
    merged = merge_same_line([_code("gosec", "CWE-89", severity="high"), second])
    assert len(merged) == count
    assert merged[0]["severity"] == "high"


def test_paths_have_one_spelling(tmp_path):
    root = tmp_path / "real"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.go").write_text("x")
    link = tmp_path / "link"
    link.symlink_to(root)
    for spelling in (f"{root}/src/a.go", f"{link}/src/a.go", "src/a.go", "./src/a.go"):
        assert relative_path(spelling, str(link)) == "src/a.go"
    assert relative_path("https://app/x", str(link)) == "https://app/x"
    assert relative_path("/etc/passwd", str(link)) == "/etc/passwd"


def test_identity_follows_the_code_not_the_line(tmp_path):
    finding = {"file_path": "a.go", "line_start": 3, "cwe": "CWE-89", "title": "t"}
    (tmp_path / "a.go").write_text("a\nb\nquery(x)\nc\nd\n")
    before = finding_identity(finding, str(tmp_path))
    (tmp_path / "a.go").write_text("new\nnew\na\nb\nquery(x)\nc\nd\n")
    assert finding_identity({**finding, "line_start": 5}, str(tmp_path)) == before
    (tmp_path / "a.go").write_text("a\nb\nquery(y)\nc\nd\n")
    assert finding_identity(finding, str(tmp_path)) != before


def test_snyk_repeats_and_errors():
    vuln = {
        "id": "S1",
        "packageName": "a",
        "version": "1",
        "identifiers": {"CVE": ["CVE-2026-1111"], "CWE": ["CWE-1"]},
    }
    found = parse_output({"displayTargetFile": "go.mod", "vulnerabilities": [vuln, vuln]})
    assert [(f["file_path"], f["cve_id"], f["cwe"]) for f in found] == [("go.mod", "CVE-2026-1111", "CWE-1")]
    assert parse_output({"ok": True, "vulnerabilities": []}) == []
    with pytest.raises(RuntimeError, match="Authentication"):
        parse_output({"ok": False, "error": "Authentication failed"})


def test_score_counts_a_package_once_and_doubts_less():
    package = [_dep("Trivy", "a", [f"CVE-2026-{n}"], severity="high") for n in (1111, 2222, 3333)]
    assert security_score_for([]) == 100
    assert security_score_for(package) == security_score_for(package[:1]) == 92
    assert security_score_for([{"severity": "critical", "confidence_score": 0.6}]) == 91
    assert security_score_for([{"severity": "critical", "confidence_score": 0.6, "reachable": True}]) == 85
    assert security_score_for([{"severity": "critical"}] * 20) == 0


def test_one_key_reported_with_different_weakness_ids_is_one_finding():
    """As recorded: Semgrep says CWE-798, Horusec CWE-312, Gitleaks nothing."""
    where = {"file_path": "certificates/key.pem", "line_start": 1, "severity": "critical", "title": "key"}
    found = [
        {
            **where,
            "category": "generic.secrets.security.detected-private-key",
            "cwe": "CWE-798",
            "detected_by": "Semgrep",
        },
        {**where, "category": "secret-exposure", "cwe": None, "detected_by": "Gitleaks"},
        {**where, "category": "Leaks Security", "cwe": "CWE-312", "detected_by": "horusec"},
    ]
    [merged] = merge_same_line(found)
    assert merged["detected_by_scanners"] == ["Gitleaks", "horusec", "Semgrep"]


@pytest.mark.parametrize("weak_first", [True, False])
def test_the_stronger_evidence_wins_when_two_scanners_agree(weak_first):
    weak = _code("Horusec", "CWE-798", review_hint="name match", in_test_code=True, severity="medium")
    strong = _code("TruffleHog", "CWE-798", verified=True, severity="critical")
    [merged] = merge_same_line([weak, strong] if weak_first else [strong, weak])
    assert merged["verified"] and merged["severity"] == "critical"
    assert "review_hint" not in merged and "in_test_code" not in merged


def test_a_doubt_both_share_stays():
    both = [_code(s, "CWE-798", review_hint="name match") for s in ("Horusec", "Bandit")]
    assert merge_same_line(both)[0]["review_hint"] == "name match"


def test_a_tie_between_severities_goes_to_the_worse_one():
    pair = [_code("a", "CWE-1", severity="low"), _code("b", "CWE-1", severity="high")]
    assert [f["severity"] for f in filter_false_positives(pair)] == ["high"]


@pytest.mark.parametrize(
    "path", ["requirements/base.txt", "setup.py", "uv.lock", "constraints.txt", "a/App.csproj"]
)
def test_every_file_that_names_the_package_is_kept(path):
    pair = [
        _dep(s, "a", ["CVE-2026-1" + "111"], file_path=p)
        for s, p in (("Trivy", path), ("Grype", "requirements-dev.txt"))
    ]
    assert set(merge_dependencies(pair)[0]["manifests"]) == {path, "requirements-dev.txt"}
