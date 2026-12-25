"""Finding text comes from scanned code: the PDF must print it, never interpret it."""

from __future__ import annotations

import re

import pytest
from reportlab import rl_config

from reporting.pdf_report import PDFSecurityReport

HOSTILE = [
    "<br>",
    "<a href=x>",
    "Use of <a target=_blank> without rel",
    "</para><para>",
    "<img src='/etc/hosts'/>",
    "a & b &unknown; <",
    "\x00\x0bcontrol",
]
FINDING_FIELDS = (
    "title",
    "description",
    "file_path",
    "line_start",
    "line_end",
    "detected_by",
    "owasp_category",
    "remediation",
    "fix_recommendation",
    "type",
)


@pytest.fixture(autouse=True)
def readable_pdf(monkeypatch):
    monkeypatch.setattr(rl_config, "pageCompression", 0)


def _pdf(finding=None, repo=None, scan=None) -> bytes:
    finding = {"severity": "high", "title": "t", "description": "d", "file_path": "a.py", **(finding or {})}
    scan = {"id": "s1", "status": "completed", "started_at": "2026-12-01T10:00:00+00:00", **(scan or {})}
    return PDFSecurityReport().generate_report({"name": "repo", **(repo or {})}, scan, [finding])


@pytest.mark.parametrize("field", FINDING_FIELDS)
@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_markup_in_any_finding_field(field, text):
    assert _pdf(finding={field: text}).startswith(b"%PDF")


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_markup_in_repository_and_scan_fields(text):
    reasons = [{"scanner": text, "reason": text}]
    scan = {
        "id": text,
        "status": text,
        "scanners_used": [text],
        "status_reasons": reasons,
        "warnings": [text],
    }
    assert _pdf(repo={"name": text}, scan=scan).startswith(b"%PDF")


def test_markup_is_printed_as_text():
    pdf = _pdf(finding={"title": "tag <br> here"})
    assert b"tag <br> here" in b"".join(re.findall(rb"\((.*?)\) Tj", pdf))


@pytest.mark.parametrize("field", ["title", "description", "file_path", "remediation", "detected_by"])
def test_missing_and_very_long_values(field):
    assert _pdf(finding={field: None}).startswith(b"%PDF")
    assert _pdf(finding={field: "line\n" * 4000}).startswith(b"%PDF")


def test_the_report_says_when_the_scan_did_not_complete():
    scan = {"status": "partial", "status_reasons": [{"scanner": "gosec", "reason": "crashed"}]}
    pdf = _pdf(scan=scan)
    assert b"PARTIAL" in pdf and b"gosec" in pdf and b"not a clean result" in pdf


def test_the_cover_uses_the_scan_date_and_never_invents_a_status():
    assert b"December 01, 2026" in _pdf()
    pdf = PDFSecurityReport().generate_report({"name": "r"}, {"id": "s"}, [])
    assert b"COMPLETED" not in pdf and b"UNKNOWN" in pdf
