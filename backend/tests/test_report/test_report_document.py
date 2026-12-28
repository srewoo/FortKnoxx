"""The report must never say more than the scan recorded (ADR-028)."""

from __future__ import annotations

from html import unescape

import pytest

from reporting.test_report.build import build_document
from reporting.test_report.findings import classify
from reporting.test_report.render import content_sha256, render_html
from tests.test_report.fixtures import JWT, access, finding, ledger, live_scan, step

REPO = {"id": "repo-1", "name": "shop"}


def build(scan, rows=(), **more):
    return build_document(scan, REPO, list(rows), report_id="rep_1", version=1, generated_by="token:t",
                          hidden_total=scan.get("hidden_total"), **more)  # fmt: skip


def area(doc, area_id):
    return next(a for a in doc.coverage if a.id == area_id)


class TestFindingClass:
    def test_should_call_a_finding_proven_only_with_a_control_and_an_attack(self):
        assert classify(finding("f1"), "live") == "proven"

    def test_should_not_call_a_confirmed_finding_proven_without_a_control(self):
        only_attack = finding("f1", evidence_bundle={"chain": [step("attack")]})
        assert classify(only_attack, "live") == "observed"

    def test_should_send_a_confirmed_finding_with_no_exchange_to_review(self):
        assert classify(finding("f1", evidence_bundle={}), "live") == "needs_review"

    def test_should_call_a_tool_finding_tool_reported(self):
        zap = finding("f1", detected_by="zap_dast", proof_outcome=None, evidence_bundle=None, test_id=None)
        assert classify(zap, "live") == "tool_reported"

    def test_should_call_every_finding_of_a_code_scan_static(self):
        assert classify(finding("f1"), "repository") == "static"


class TestCoverage:
    def test_should_say_tested_nothing_found_only_with_decided_tests(self):
        got = area(build(live_scan()), "accesssuite")
        assert got.status == "tested_nothing_found" and got.extent == "4 of 4 test cases decided"

    def test_should_not_say_tested_when_the_target_stopped_answering(self):
        lost = live_scan(coverage_ledger=ledger(("AccessSuite", "completed"), ("Target", "failed")))
        assert area(build(lost), "accesssuite").status == "inconclusive"

    def test_should_not_say_tested_when_the_suite_was_skipped(self):
        skipped = live_scan(access_suite={"status": "skipped", "reason": "no test users"})
        got = area(build(skipped), "accesssuite")
        assert got.status == "not_tested" and "no test users" in got.reason

    def test_should_not_say_tested_when_every_test_was_undecided(self):
        undecided = live_scan(access_suite=access(inconclusive=[{}] * 4))
        assert area(build(undecided), "accesssuite").status == "inconclusive"

    def test_should_list_a_check_that_did_not_run_as_not_tested_with_its_reason(self):
        got = area(build(live_scan()), "zap")
        assert got.status == "not_tested" and got.reason == "ZAP was not requested"

    def test_should_say_only_that_a_quiet_probe_ran(self):
        assert area(build(live_scan()), "headerprobe").status == "tool_ran_no_alert"

    def test_should_show_no_coverage_row_as_tested_when_nothing_was_recorded(self):
        doc = build(live_scan(coverage_ledger=None, access_suite=None))
        assert doc.coverage == [] and doc.residue is None

    def test_should_mark_the_area_of_a_proven_finding(self):
        got = area(build(live_scan(), [finding("f1")]), "accesssuite")
        assert got.status == "finding_proven" and got.finding_refs == ["F-001"]

    def test_should_never_mark_a_code_scan_as_having_tested_the_running_application(self):
        code = {"id": "s", "repo_id": "repo-1", "status": "completed",
                "coverage_ledger": ledger(("semgrep", "completed"))}  # fmt: skip
        doc = build(code, [finding("f1", detected_by="semgrep", test_id=None)])
        assert area(doc, "running-application").status == "not_tested"
        assert area(doc, "semgrep").status == "finding_reported"  # static analysis never proves
        assert doc.header.title == "Static Security Analysis Report"

    @pytest.mark.parametrize("scan", [
        live_scan(), live_scan(status="partial"), live_scan(access_suite=None),
        live_scan(coverage_ledger=ledger(("AccessSuite", "failed"), ("Target", "failed"))),
    ])  # fmt: skip
    def test_should_back_every_tested_row_with_decided_tests(self, scan):
        for row in build(scan).coverage:
            if row.status == "tested_nothing_found":
                assert row.extent and not row.extent.startswith("0 of")


class TestAgentRun:
    RUN = {"coverage": {"cells": 4, "decided": 3, "waived_cells": ["x"]},
           "injection": {"classes": ["sqli", "cmd"], "by_class": {"sqli": {"not_vulnerable": 2}, "cmd": {}}}}  # fmt: skip

    def scan(self, **more):
        return live_scan(scan_type="pentest", access_suite=None, pentest={**self.RUN, **more},
                         coverage_ledger=ledger(("AgentPentest", "partial")))  # fmt: skip

    def test_should_say_how_little_an_agents_injection_tests_cover(self):
        doc = build(self.scan())
        assert area(doc, "injection:sqli").extent == "2 tests, only on inputs the agent chose"
        assert area(doc, "injection:cmd").status == "not_tested"
        assert area(doc, "agent").extent == "3 of 4 checks decided; 1 waived by the agent"
        assert doc.header.title == "Security Test Report (automated, model-directed)"

    def test_should_keep_model_written_text_out_of_the_report(self):
        doc = build(self.scan(narrative="The application is secure."))
        assert "The application is secure." not in render_html(doc)
        assert any("no model-written text" in line for line in doc.limitations)


class TestHonesty:
    def test_should_say_the_engagement_was_not_recorded_and_fill_nothing_in(self):
        doc = build(live_scan(engagement=None))
        assert not doc.engagement.recorded and doc.engagement.target is None
        assert any("was not recorded" in line for line in doc.limitations)

    def test_should_mark_an_unfinished_run_incomplete(self):
        doc = build(live_scan(status="partial", error_message="the access tests could not run"))
        assert doc.summary.incomplete and "INCOMPLETE" in render_html(doc)

    def test_should_never_title_itself_a_penetration_test(self):
        for scan in (live_scan(), live_scan(scan_type="pentest"), {**live_scan(), "scan_type": None}):
            html = render_html(build(scan, [finding("f1")]))
            assert "Penetration Test Report" not in html and "This is not a penetration test." in html

    def test_should_make_counts_equal_the_list(self):
        doc = build(live_scan(), [finding("f1"), finding("f2", severity="low")])
        assert doc.summary.findings_total == len(doc.findings) == sum(doc.summary.by_severity.values())

    def test_should_list_a_dismissed_finding_apart_from_the_findings(self):
        doc = build(live_scan(), [finding("f1", triage_status="false_positive")])
        assert doc.findings == [] and doc.dismissed_total == 1

    def test_should_carry_the_sign_in_result_the_run_found(self):
        assert build(live_scan()).engagement.identities[0]["login_verified"] == "verified"


class TestRedactionAndEscaping:
    def test_should_keep_planted_secrets_out_of_every_rendering(self):
        doc = build(live_scan(), [finding("f1")])
        for text in (doc.model_dump_json(), render_html(doc)):
            for secret in (JWT, "hunter2secret", "tok-12345678", "sid=abcdef123456", "bob@example.com"):
                assert secret not in text

    def test_should_drop_bodies_in_minimal_mode(self):
        doc = build(live_scan(), [finding("f1")], evidence="minimal")
        shown = doc.findings[0]
        assert shown.diff is None and shown.reproduce_command is None
        assert all(e.body_excerpt is None for e in shown.evidence) and shown.evidence[0].body_sha256

    def test_should_render_target_text_as_text(self):
        nasty = finding(
            "f1", title="<script>alert(1)</script>", description="</style><img src=x onerror=1>\u202eevil"
        )
        html = render_html(build(live_scan(), [nasty]))
        assert "<script>alert" not in html and "<img" not in html and "\u202e" not in html
        assert "\\u{202E}" in html

    def test_should_ship_no_script_and_a_content_policy(self):
        html = render_html(build(live_scan(), [finding("f1")]))
        assert "<script" not in html and "href=" not in html
        assert "default-src 'none'" in unescape(
            html
        )  # the policy sits in an attribute, so it is escaped there

    def test_should_not_repeat_what_a_secret_scanner_matched(self):
        leak = finding(
            "f1", detected_by="gitleaks", description="AKIAIOSFODNN7EXAMPLE in config", test_id=None
        )
        doc = build({"id": "s", "repo_id": "repo-1", "status": "completed"}, [leak])
        assert doc.findings[0].description == "A secret was found here."

    def test_should_change_the_hash_when_the_content_changes(self):
        assert content_sha256(build(live_scan())) != content_sha256(build(live_scan(), [finding("f1")]))
