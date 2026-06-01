"""
Unit tests for the newly-wired language SAST wrappers: Brakeman (Ruby)
and njsscan (JS/Node). These do NOT require the underlying CLI — they
exercise the pure parse/convert helpers with canned tool output and
verify the wrappers degrade gracefully when the binary is absent.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanners import brakeman_scanner  # noqa: E402
from scanners import njsscan_scanner  # noqa: E402


# --------------------------------------------------------------------------- #
# Brakeman
# --------------------------------------------------------------------------- #


class TestBrakemanConvert:
    def test_converts_warning_to_vuln(self):
        warning = {
            "warning_type": "SQL Injection",
            "message": "Possible SQL injection",
            "file": "app/models/user.rb",
            "line": 23,
            "code": "User.where(\"name = '#{params[:name]}'\")",
            "confidence": "High",
            "user_input": "params[:name]",
            "link": "https://brakemanscanner.org/docs/warning_types/sql_injection/",
            "cwe_id": [89],
            "check_name": "SQL",
        }
        vuln = brakeman_scanner._to_vuln(warning)
        assert vuln["detected_by"] == "Brakeman"
        assert vuln["severity"] == "high"          # High confidence
        assert vuln["file_path"] == "app/models/user.rb"
        assert vuln["line_start"] == 23
        assert vuln["line_end"] == 23
        assert vuln["cwe"] == "CWE-89"
        assert vuln["owasp_category"] == "A03"      # injection
        assert "params[:name]" in vuln["description"]

    @pytest.mark.parametrize(
        "confidence,expected",
        [("High", "high"), ("Medium", "medium"), ("Weak", "low"), ("weird", "medium")],
    )
    def test_confidence_mapping(self, confidence, expected):
        assert brakeman_scanner._map_confidence(confidence) == expected

    def test_handles_null_line(self):
        vuln = brakeman_scanner._to_vuln({"warning_type": "XSS", "line": None})
        assert vuln["line_start"] == 0

    def test_format_cwe_variants(self):
        assert brakeman_scanner._format_cwe([89, 79]) == "CWE-89"
        assert brakeman_scanner._format_cwe(22) == "CWE-22"
        assert brakeman_scanner._format_cwe(None) == ""

    def test_skips_when_binary_missing(self, tmp_path, monkeypatch):
        monkeypatch.setattr(brakeman_scanner, "_is_brakeman_installed", lambda: False)
        result = asyncio.run(brakeman_scanner.scan(str(tmp_path)))
        assert result == []

    def test_skips_when_no_ruby_files(self, tmp_path, monkeypatch):
        monkeypatch.setattr(brakeman_scanner, "_is_brakeman_installed", lambda: True)
        (tmp_path / "main.go").write_text("package main")
        result = asyncio.run(brakeman_scanner.scan(str(tmp_path)))
        assert result == []


# --------------------------------------------------------------------------- #
# njsscan
# --------------------------------------------------------------------------- #


_NJSSCAN_OUTPUT = {
    "errors": [],
    "nodejs": {
        "node_sql_injection": {
            "files": [
                {
                    "file_path": "app.js",
                    "match_lines": [12, 12],
                    "match_position": [5, 40],
                    "match_string": "db.query('SELECT * WHERE id=' + req.params.id)",
                }
            ],
            "metadata": {
                "cwe": "CWE-89: Improper Neutralization of Special Elements",
                "owasp": "a1: Injection",
                "description": "User-controlled input in SQL query",
                "severity": "ERROR",
            },
        }
    },
    "templates": {},
    "secrets": {},
}


class TestNjsscanParse:
    def test_flattens_results(self):
        issues = njsscan_scanner._parse_results(_NJSSCAN_OUTPUT)
        assert len(issues) == 1
        v = issues[0]
        assert v["detected_by"] == "njsscan"
        assert v["severity"] == "high"          # ERROR -> high
        assert v["file_path"] == "app.js"
        assert v["line_start"] == 12
        assert v["cwe"] == "CWE-89"
        assert v["owasp_category"] == "A03"      # injection

    def test_empty_sections_yield_nothing(self):
        assert njsscan_scanner._parse_results({"nodejs": {}, "templates": {}}) == []

    def test_malformed_match_lines_default_to_zero(self):
        data = {
            "nodejs": {
                "rule_x": {
                    "files": [{"file_path": "a.js", "match_lines": None}],
                    "metadata": {"severity": "WARNING", "description": "x"},
                }
            }
        }
        issues = njsscan_scanner._parse_results(data)
        assert issues[0]["line_start"] == 0
        assert issues[0]["severity"] == "medium"

    @pytest.mark.parametrize(
        "sev,expected",
        [("ERROR", "high"), ("WARNING", "medium"), ("INFO", "low"), ("?", "medium")],
    )
    def test_severity_mapping(self, sev, expected):
        assert njsscan_scanner._map_severity(sev) == expected

    def test_skips_when_binary_missing(self, tmp_path, monkeypatch):
        monkeypatch.setattr(njsscan_scanner, "_is_njsscan_installed", lambda: False)
        result = asyncio.run(njsscan_scanner.scan(str(tmp_path)))
        assert result == []

    def test_skips_when_no_js_files(self, tmp_path, monkeypatch):
        monkeypatch.setattr(njsscan_scanner, "_is_njsscan_installed", lambda: True)
        (tmp_path / "main.py").write_text("print('hi')")
        result = asyncio.run(njsscan_scanner.scan(str(tmp_path)))
        assert result == []
