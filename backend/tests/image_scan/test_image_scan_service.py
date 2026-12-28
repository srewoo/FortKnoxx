"""How an image scan ends (ADR-032): a report, or a failure with its reason and no counts."""

from __future__ import annotations

import asyncio
import subprocess

import pytest

from scanners import trivy_image
from scanners.trivy_image import ImageScanFailed
from services import image_scan
from tests.api.memdb import MemDB

REF = "ghcr.io/owner/app:1"
DIGEST = "sha256:" + "d" * 64


def _vuln(cve: str, name: str, version: str, fixed: str | None, severity: str = "HIGH", **more) -> dict:
    return {"VulnerabilityID": cve, "PkgName": name, "InstalledVersion": version, "FixedVersion": fixed,
            "Severity": severity, "Title": f"{cve} title", **more}  # fmt: skip


def _report(digest: str | None = DIGEST) -> dict:
    return {
        "Metadata": {"ImageID": "sha256:" + "1" * 64, "RepoDigests": [f"ghcr.io/owner/app@{digest}"] if digest else [],
                     "OS": {"Family": "alpine", "Name": "3.10.0", "EOSL": True}, "Size": 123},
        "Results": [
            {"Target": "ghcr.io/owner/app:1 (alpine 3.10.0)", "Class": "os-pkgs", "Type": "alpine",
             "Vulnerabilities": [_vuln("CVE-1", "musl", "1.1.22-r2", "1.1.22-r3", "CRITICAL"),
                                 _vuln("CVE-1", "musl", "1.1.22-r2", "1.1.22-r3", "CRITICAL")]},
            {"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg",
             "Vulnerabilities": [_vuln("CVE-2", "Flask", "0.12", "0.12.3", PkgPath="usr/lib/Flask.dist-info/METADATA"),
                                 _vuln("CVE-3", "odd", "1", None, "UNKNOWN")]},
            {"Target": "secrets", "Class": "secret"},
        ],
    }  # fmt: skip


def _run(coro):
    return asyncio.run(coro)


async def _scan(db, report=None, error=None, reference=REF, monkeypatch=None):
    def fake(reference_text):
        assert reference_text.startswith("ghcr.io/owner/app")  # the normalised reference, never raw input
        if error:
            raise error
        return report

    monkeypatch.setattr(trivy_image, "scan_reference", fake)
    doc = await image_scan.start(db, "repo-1", reference, actor="t")
    await image_scan.run(db, doc["id"], "repo-1", doc["image"]["reference"])
    return await db.scans.find_one({"id": doc["id"]})


def test_should_store_findings_with_versions_origin_and_the_digest(monkeypatch):
    db = MemDB()
    scan = _run(_scan(db, _report(), monkeypatch=monkeypatch))
    assert scan["status"] == "completed" and scan["image"]["digest"] == DIGEST
    assert scan["image"]["reference"] == REF and scan["image"]["os"] == "alpine 3.10.0"
    assert (scan["vulnerabilities_count"], scan["critical_count"], scan["high_count"]) == (3, 1, 1)
    assert "security_score" not in scan  # an image scan has no health score
    rows = {row["package"]: row for row in db.vulnerabilities.docs}
    assert len(db.vulnerabilities.docs) == 3  # the repeated report of one flaw is one finding
    assert rows["musl"]["package_origin"] == "system" and rows["musl"]["fixed_version"] == "1.1.22-r3"
    assert rows["Flask"]["package_origin"] == "application" and rows["Flask"]["installed_version"] == "0.12"
    assert rows["Flask"]["file_path"] == "usr/lib/Flask.dist-info/METADATA"
    assert rows["odd"]["fixed_version"] is None and rows["odd"]["severity"] == "unknown"  # not guessed
    assert all(row["scan_id"] == scan["id"] and row["detected_by"] == "Trivy" for row in rows.values())


def test_should_say_so_when_the_registry_reported_no_digest(monkeypatch):
    scan = _run(_scan(MemDB(), _report(None), monkeypatch=monkeypatch))
    assert scan["status"] == "completed" and scan["image"]["digest"] is None
    assert scan["image"]["image_id"] and "digest was not reported" in scan["warnings"][0]


@pytest.mark.parametrize(
    ("code", "sentence"),
    [("tool_missing", "Trivy is not installed on this server"), ("registry_unreachable", "x"), ("auth_needed", "x"),
     ("too_large", "x"), ("timed_out", "x"), ("bad_report", "x"), ("not_found", "x")],
)  # fmt: skip
def test_should_end_failed_with_the_reason_and_no_counts(code, sentence, monkeypatch):
    db = MemDB()
    scan = _run(_scan(db, error=ImageScanFailed(code, sentence), monkeypatch=monkeypatch))
    assert (
        scan["status"] == "failed" and scan["image"]["failure"] == code and scan["error_message"] == sentence
    )
    assert scan["status_reasons"][0]["code"] == code
    assert "vulnerabilities_count" not in scan and "critical_count" not in scan
    assert db.vulnerabilities.docs == [] and scan["image"]["digest"] is None


def test_should_end_failed_when_the_scan_crashes(monkeypatch):
    scan = _run(_scan(MemDB(), error=ValueError("boom /secret/path"), monkeypatch=monkeypatch))
    assert scan["status"] == "failed" and scan["image"]["failure"] == "tool_error"
    assert "secret" not in scan["error_message"]


def test_should_fail_when_another_digest_is_served_than_the_one_asked_for(monkeypatch):
    db = MemDB()
    asked = "sha256:" + "e" * 64
    scan = _run(_scan(db, _report(), reference=f"ghcr.io/owner/app@{asked}", monkeypatch=monkeypatch))
    assert scan["status"] == "failed" and scan["image"]["failure"] == "digest_mismatch"
    assert db.vulnerabilities.docs == []


def test_should_not_overwrite_a_scan_that_was_cancelled_meanwhile(monkeypatch):
    db = MemDB()

    def cancelled_meanwhile(_reference):
        db.scans.docs[0]["status"] = "cancelled"
        return _report()

    monkeypatch.setattr(trivy_image, "scan_reference", cancelled_meanwhile)
    doc = _run(image_scan.start(db, "repo-1", REF, actor="t"))
    _run(image_scan.run(db, doc["id"], "repo-1", REF))
    assert db.scans.docs[0]["status"] == "cancelled"


def test_should_refuse_a_second_scan_of_the_same_image_and_a_fourth_running_one():
    db = MemDB()
    _run(image_scan.start(db, "repo-1", "ghcr.io/owner/app", actor="t"))
    with pytest.raises(image_scan.Busy, match="already being scanned"):
        _run(image_scan.start(db, "repo-1", "ghcr.io/owner/app:latest", actor="t"))
    for name in ("b", "c"):
        _run(image_scan.start(db, "repo-1", f"ghcr.io/owner/{name}", actor="t"))
    with pytest.raises(image_scan.Busy, match="3 image scans"):
        _run(image_scan.start(db, "repo-2", "ghcr.io/owner/d", actor="t"))


# The texts below were printed by Trivy 0.67 (see test_trivy_image_real.py for the live check).
@pytest.mark.parametrize(
    ("stderr", "code"),
    [
        ("FATAL\tError\tuncompressed layers size 10.2kB exceeds maximum allowed size 1kB", "too_large"),
        ("remote error: GET http://h/v2/x/manifests/1: UNAUTHORIZED: authentication required", "auth_needed"),
        ("remote error: GET http://h/v2/x/manifests/2: MANIFEST_UNKNOWN: manifest unknown", "not_found"),
        (
            'Get "https://registry.invalid/v2/": dial tcp: lookup registry.invalid: no such host',
            "registry_unreachable",
        ),
        ("dial tcp 127.0.0.1:9: connect: connection refused", "registry_unreachable"),
        ("something nobody has seen before", "tool_error"),
        ("", "tool_error"),
    ],
)
def test_should_read_trivys_own_words_for_why_it_stopped(stderr, code):
    assert trivy_image.classify(stderr).code == code


def test_should_only_ask_the_registry_and_never_a_container_socket(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(cmd=cmd, kwargs=kwargs)
        return subprocess.CompletedProcess(cmd, 0, '{"Metadata": {}, "Results": []}', "")

    monkeypatch.setattr(trivy_image.scanner_proc, "run", fake_run)
    trivy_image.scan_reference("ghcr.io/owner/app:1")
    cmd = seen["cmd"]
    assert cmd[cmd.index("--image-src") + 1] == "remote" and cmd[-1] == "ghcr.io/owner/app:1"
    assert cmd[cmd.index("--scanners") + 1] == "vuln" and "--max-image-size" in cmd
    assert "--insecure" not in cmd and "--input" not in cmd
    assert seen["kwargs"]["needs_network"] is True and "checkout" not in seen["kwargs"]


@pytest.mark.parametrize(
    ("outcome", "code"),
    [(FileNotFoundError(2, "No such file"), "tool_missing"),
     (subprocess.TimeoutExpired(["trivy"], 1), "timed_out"),
     (subprocess.CompletedProcess([], 0, "not json", ""), "bad_report"),
     (subprocess.CompletedProcess([], 0, "[]", ""), "bad_report"),
     (subprocess.CompletedProcess([], 0, "", ""), "bad_report")],
)  # fmt: skip
def test_should_never_turn_a_missing_tool_or_an_empty_report_into_a_clean_result(outcome, code, monkeypatch):
    def fake_run(cmd, **kwargs):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(trivy_image.scanner_proc, "run", fake_run)
    with pytest.raises(ImageScanFailed) as refused:
        trivy_image.scan_reference("ghcr.io/owner/app:1")
    assert refused.value.code == code
