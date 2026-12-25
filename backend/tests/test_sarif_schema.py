"""The SARIF export must satisfy the official OASIS 2.1.0 schema, whatever a scanner stored."""

from __future__ import annotations

import json
import re
from pathlib import Path

import jsonschema
import pytest

from exporters import sarif
from exporters.sarif_uri import web_link
from services.scan_aggregator import ScanAggregator

_SCHEMA = json.loads((Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text())


def _errors(document: dict) -> list[str]:
    validator = jsonschema.Draft4Validator(_SCHEMA, format_checker=jsonschema.FormatChecker())
    return [f"{list(e.absolute_path)}: {e.message[:200]}" for e in validator.iter_errors(document)]


def _every_family() -> list[dict]:
    """One finding through each aggregation path a repository scan stores."""
    agg = ScanAggregator(repo_id="r", scan_id="s")
    agg.add_semgrep([{"check_id": "py.eval", "path": "src/a b.py", "start": {"line": 3}, "end": {"line": 3},
                      "extra": {"severity": "ERROR", "message": "eval", "lines": "eval(x)", "metadata": {"cwe": "CWE-95"}}}])  # fmt: skip
    agg.add_gitleaks([{"File": "c#/.env", "StartLine": 1, "EndLine": 1, "RuleID": "aws-access-token",
                       "Description": "AWS key", "Secret": "AKIAxxxx"}])  # fmt: skip
    agg.add_trivy([{"Target": "package-lock.json", "PkgName": "lodash", "InstalledVersion": "4.0.0",
                    "VulnerabilityID": "CVE-2021-23337", "Severity": "CRITICAL", "Title": "t",
                    "CVSS": {"nvd": {"V3Score": 9.1}}}])  # fmt: skip
    agg.add_checkov([{"check_id": "CKV_AWS_20", "check_name": "Public bucket", "file_path": "/main.tf",
                      "repo_file_path": "/main.tf", "file_line_range": [1, 4], "check_result": {"result": "FAILED"},
                      "guideline": "https://docs.prismacloud.io/x"}])  # fmt: skip
    plain = {"title": "t", "description": "d", "severity": "low", "file_path": "x.js", "line_start": 2}
    for add in (agg.add_bandit, agg.add_trufflehog, agg.add_grype, agg.add_eslint, agg.add_brakeman,
                agg.add_njsscan, agg.add_codeql, agg.add_nuclei, agg.add_dataflow, agg.add_enhanced_security,
                agg.add_dep_audit):  # fmt: skip
        add([{**plain, "category": add.__name__, "references": []}])
    return agg.vulnerabilities


HOSTILE = [
    {"id": "1", "severity": "high"},
    {"id": "2", "title": None, "description": None, "severity": None, "file_path": None},
    {"id": "3", "title": "", "references": ["CWE-79", "see the docs", None], "file_path": "a b\\c%.py"},
    {
        "id": "4",
        "references": ["not a url", "https://example.com/a b"],
        "line_start": "12",
        "file_path": "a.py",
    },
    {"id": "5", "url": "http://localhost:8000/items?q=<script> x", "severity": "CRITICAL"},
    {"id": "6", "file_path": "http://localhost:8000/a|b{c}", "line_start": -1, "fingerprint": None},
    {"id": "7", "references": "https://example.com/not-a-list", "cvss_score": "n/a", "file_path": "[x].py"},
    {"id": "8", "cvss_score": 99, "file_path": "c:/x.py", "fingerprint": 123, "inline_suppressed": True},
]


def test_every_scanner_family_exports_valid_sarif():
    findings = _every_family()
    assert len({f["detected_by"] for f in findings}) >= 6
    document = sarif.export(findings, scan={"status": "completed"})
    assert _errors(document) == []
    assert len(document["runs"][0]["results"]) == len(findings)


@pytest.mark.parametrize("finding", HOSTILE, ids=lambda f: f["id"])
def test_incomplete_and_odd_findings_export_valid_sarif(finding):
    assert _errors(sarif.export([finding])) == []


@pytest.mark.parametrize(
    "link", ["http://h:abc/x", "http://h:80:80/", "http://u:p@@h/", "http://h:99999999/", "http://[::1/x"]
)
def test_a_malformed_link_cannot_make_the_file_invalid(link):
    # Asserted directly: the schema's "uri" format is only checked where rfc3987 is installed.
    assert web_link(link) is None
    finding = {"id": "1", "url": link, "references": [link], "file_path": link}
    assert _errors(sarif.export([finding])) == []


def test_a_link_with_characters_a_uri_forbids_is_encoded():
    encoded = web_link('http://ex ample.com/a b|{c}<d>"e^`?q=%zz x#g h')
    assert encoded and re.fullmatch(r"(?:[A-Za-z0-9._~:/?#@!$&'()*+,;=\-\[\]]|%[0-9A-Fa-f]{2})+", encoded)


@pytest.mark.parametrize("line", ["\u00b2", "9" * 5000, "\u0663", "1.5"])
def test_an_odd_line_number_does_not_break_the_export(line):
    assert _errors(sarif.export([{"id": "1", "file_path": "a.py", "line_start": line}])) == []


def test_a_lone_surrogate_can_still_be_written_out():
    finding = {"id": "1", "title": "a\ud800b", "description": "\udfff", "category": "x\ud800"}
    finding["file_path"] = "a\udcff.py"
    json.dumps(sarif.export([finding]), ensure_ascii=False).encode("utf-8")


def test_a_reference_that_is_a_link_is_kept_as_help():
    (rule,) = sarif.export([{"id": "1", "references": ["CWE-79", "https://example.com/x"]}])["runs"][0][
        "tool"
    ]["driver"]["rules"]
    assert rule["helpUri"] == "https://example.com/x"


def test_paths_are_relative_uris_inside_the_repository():
    (result,) = sarif.export([{"id": "1", "file_path": "/dir with space/a#b.py", "line_start": 4}])["runs"][
        0
    ]["results"]
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "dir%20with%20space/a%23b.py"
    assert location["region"] == {"startLine": 4}


def test_a_finding_without_a_place_gets_no_invented_location():
    (result,) = sarif.export([{"id": "1", "file_path": "unknown"}])["runs"][0]["results"]
    assert "locations" not in result


def test_code_hosts_can_rank_a_rule_by_its_worst_finding():
    findings = [
        {"rule_id": "r", "severity": "low"},
        {"rule_id": "r", "severity": "critical"},
        {"rule_id": "cvss", "severity": "low", "cvss_score": 8.1},
    ]
    rules = sarif.export(findings)["runs"][0]["tool"]["driver"]["rules"]
    assert [r["properties"]["security-severity"] for r in rules] == ["9.5", "8.1"]
