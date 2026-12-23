"""ZAP report parsing: a setting seen on many pages is one finding; each proven injection is its own."""

from __future__ import annotations

import json

from scanners.zap.report import parse_report


def _report(tmp_path, alerts: list[dict]):
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"site": [{"alerts": alerts}]}))
    return path


def _instance(path: str, attack: str = "", method: str = "GET") -> dict:
    return {
        "uri": f"http://app.test{path}",
        "method": method,
        "param": "q" if attack else "",
        "attack": attack,
    }


def test_a_setting_seen_on_many_pages_is_one_finding_that_lists_them(tmp_path):
    alert = {
        "name": "Cross-Domain Misconfiguration", "riskcode": "2", "cweid": "264", "desc": "CORS is open.",
        "instances": [_instance("/b"), _instance("/a"), _instance("/a"), _instance("/c", method="POST")],
    }  # fmt: skip
    (finding,) = parse_report(_report(tmp_path, [alert]))
    assert finding["file_path"] == "/a"  # the same address every scan, whatever order ZAP lists them in
    assert finding["affected_urls"] == ["GET /a", "GET /b", "POST /c"] and finding["occurrences"] == 3
    assert "Seen at 3 addresses: GET /a, GET /b, POST /c" in finding["description"]
    assert finding["severity"] == "medium"


def test_one_page_is_reported_as_before(tmp_path):
    alert = {
        "name": "Server Leaks Version",
        "riskcode": "1",
        "instances": [_instance("/")],
        "desc": "Banner.",
    }
    (finding,) = parse_report(_report(tmp_path, [alert]))
    assert (
        finding["description"] == "Banner." and "affected_urls" not in finding and finding["file_path"] == "/"
    )


def test_each_proven_injection_stays_its_own_finding(tmp_path):
    alert = {
        "name": "SQL Injection", "riskcode": "3", "cweid": "89", "desc": "x",
        "instances": [_instance("/search", "' OR 1=1--"), _instance("/login", "' OR 1=1--", "POST"), _instance("/seen")],
    }  # fmt: skip
    findings = parse_report(_report(tmp_path, [alert]))
    assert [(f["method"], f["file_path"], f["param"]) for f in findings] == [
        ("GET", "/search", "q"), ("POST", "/login", "q"), ("GET", "/seen", ""),
    ]  # fmt: skip
    assert all(f["severity"] == "high" and "affected_urls" not in f for f in findings)


def test_a_missing_or_broken_report_is_no_findings(tmp_path):
    assert parse_report(tmp_path / "none.json") == []
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    assert parse_report(broken) == []


def test_two_cookies_without_a_flag_are_two_findings(tmp_path):
    def cookie(name: str, path: str) -> dict:
        return {"uri": f"http://app.test{path}", "method": "GET", "param": name, "attack": ""}

    alert = {"name": "Cookie No HttpOnly Flag", "riskcode": "1", "desc": "x",
             "instances": [cookie("session", "/a"), cookie("session", "/b"), cookie("lang", "/a")]}  # fmt: skip
    findings = parse_report(_report(tmp_path, [alert]))
    assert [(f["param"], f.get("occurrences")) for f in findings] == [("lang", None), ("session", 2)]
