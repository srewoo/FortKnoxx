"""Unit 4: what goes into a message. No evidence, no snippets, no secrets, no "clean"."""

from __future__ import annotations

import pytest

from services.notify.content import build, gate_summary
from services.notify.models import Counts, Detail, Event, EventName, GateSummary

# Made up, and split so that push protection does not take it for a real key.
KEY = "sk_live_" + "51HxQz9KpL2mN8vR4tYw7Bc3Df"


def _finding(**extra):
    base = {"id": "f1", "severity": "high", "title": "SQL injection", "file_path": "src/db.py",
            "line_start": 7, "rule_id": "py.sqli", "description": "Query built from input.",
            "recommendation": "Use parameters.", "code_snippet": "SNIPPET-MUST-NOT-LEAVE",
            "detected_by": "semgrep"}  # fmt: skip
    return {**base, **extra}


def _event(*findings, **extra) -> Event:
    base = {"name": EventName.FINDING_NEW_HIGH, "source": "scan:s1", "repo_id": "r1", "repository": "shop",
            "scan_id": "s1", "status": "completed", "findings": list(findings)}  # fmt: skip
    return Event(**{**base, **extra})


def _build(*events, detail=Detail.TITLES):
    return build(list(events), delivery_id="d1", detail=detail)


def _text(notification) -> str:
    return notification.model_dump_json()


def test_counts_level_sends_numbers_only():
    note = _build(_event(_finding(), _finding(id="f2", severity="critical")), detail=Detail.COUNTS)
    assert note.findings == [] and note.more_count == 2
    assert (note.counts.critical, note.counts.high) == (1, 1)
    assert "SQL" not in _text(note) and "src/db.py" not in _text(note)


def test_titles_level_has_title_location_rule_and_no_description():
    line = _build(_event(_finding())).findings[0]
    assert (line.title, line.location, line.rule) == ("SQL injection", "src/db.py:7", "py.sqli")
    assert line.description == "" and line.remediation == ""


def test_full_level_adds_description_for_static_findings_and_never_the_snippet():
    note = _build(_event(_finding()), detail=Detail.FULL)
    assert note.findings[0].description == "Query built from input."
    assert note.findings[0].remediation == "Use parameters."
    assert "SNIPPET-MUST-NOT-LEAVE" not in _text(note)


@pytest.mark.parametrize(
    "extra",
    [
        {"detected_by": "Auth Scanner (AI)"},
        {"severity_source": "llm"},
        {"url": "https://app/api/users/4711", "method": "GET", "file_path": "https://app/api/users/4711"},
        {"evidence_bundle": {"steps": []}},
        {"proof_outcome": "confirmed"},
        {"file_path": "https://app/x"},
    ],
)
def test_live_agent_and_ai_findings_never_carry_a_description(extra):
    finding = _finding(description="object 4711 returned alice@example.com", **extra)
    note = _build(_event(finding), detail=Detail.FULL)
    assert note.findings[0].description == "" and note.findings[0].remediation == ""
    assert "alice@" not in _text(note)


@pytest.mark.parametrize("kind", ["live", "agent"])
def test_no_description_for_anything_from_a_live_or_agent_scan(kind):
    note = _build(_event(_finding(), scan_kind=kind), detail=Detail.FULL)
    assert note.findings[0].description == ""


def test_live_location_is_method_and_path_without_query_or_credentials():
    url = "https://user:pw@app.example.com/reset?token=abc123&x=1"
    note = _build(_event(_finding(url=url, file_path=url, method="get"), scan_kind="live"))
    assert note.findings[0].location == "GET https://app.example.com/reset"


def test_a_secret_finding_is_named_by_its_rule_only():
    finding = _finding(category="secrets", title=f"Hardcoded key {KEY}", rule_id="stripe-key",
                       description=f"found {KEY}")  # fmt: skip
    note = _build(_event(finding), detail=Detail.FULL)
    assert note.findings[0].title == "stripe-key" and note.findings[0].description == ""
    assert KEY not in _text(note)


def test_keys_are_masked_everywhere():
    finding = _finding(title=f"leak {KEY}", description=f"token = '{KEY}'", file_path=f"keys/{KEY}.py")
    assert KEY not in _text(_build(_event(finding), detail=Detail.FULL))


def test_at_most_ten_most_severe_and_the_rest_counted():
    findings = [_finding(id=f"f{n}", severity="high", title=f"t{n}") for n in range(14)]
    note = _build(_event(*findings, _finding(id="c", severity="critical", title="worst")))
    assert len(note.findings) == 10 and note.more_count == 5 and note.findings[0].title == "worst"


def test_control_characters_and_long_text_are_cut():
    finding = _finding(title="a\r\nBcc: x\x00" + "y" * 100_000)
    note = _build(_event(finding, repository="sh\r\nop"))
    assert "\n" not in note.findings[0].title and "\x00" not in note.findings[0].title
    assert len(note.findings[0].title) <= 200 and note.repository == "sh op"


def test_events_of_one_scan_become_one_digest_that_says_what_did_not_run():
    gate = GateSummary(passed=False, breach_count=1, reason_codes=["severity_breach"])
    counts = Counts(high=1, held_for_review=3, not_run_scanners=["trivy"], inconclusive_checks=2)
    note = _build(
        _event(name=EventName.GATE_FAILED, gate=gate, status="partial", counts=counts),
        _event(_finding()),
        _event(name=EventName.SCAN_INCOMPLETE, status="partial"),
    )
    assert note.events == [EventName.GATE_FAILED, EventName.FINDING_NEW_HIGH, EventName.SCAN_INCOMPLETE]
    assert note.gate == gate and note.status == "partial"
    assert note.counts.not_run_scanners == ["trivy"] and note.counts.held_for_review == 3


def test_the_link_needs_a_public_url(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_PUBLIC_URL", raising=False)
    assert _build(_event()).link is None
    monkeypatch.setenv("FORTKNOXX_PUBLIC_URL", "https://fk.example.com/")
    assert _build(_event()).link == "https://fk.example.com/scan/s1"
    monkeypatch.setenv("FORTKNOXX_PUBLIC_URL", "javascript:alert(1)")
    assert _build(_event()).link is None


def test_gate_reasons_become_codes_without_the_endpoint_text():
    verdict = {
        "passed": False,
        "breach_count": 2,
        "scan_completeness": "PARTIAL",
        "breaches": [{"kev": True}, {"kev": False}],
        "access_changes": {"widened": [{"endpoint": "GET /admin/users", "role": "viewer"}],
                           "new_outsider_access": []},
        "reasons": ["Access widened: GET /admin/users now allows viewer"],
    }  # fmt: skip
    summary = gate_summary(verdict)
    assert summary.reason_codes == ["scan_incomplete", "severity_breach", "known_exploited", "access_widened"]
    assert "/admin" not in summary.model_dump_json() and summary.breach_count == 2


@pytest.mark.parametrize(
    "name",
    [
        "src/api/v2/orders_controller.py",
        "backend/services/s3_upload_handler.py",
        "services/api2/handlers/dockerfile",
        "GHSA-jfh8-c2jp-5v3q",
        "log4j-core-2.14.1-SNAPSHOT",
        "payments-service-v2-eu1",
        "python.lang.security.audit.md5-used-as-password",
        "src/components/S3ToEc2Sync.tsx",
        "app/Http/Controllers/Api/V1/OAuth2Controller.php",
        "src/api/v2/auth/OAuth2LoginHandler.ts",
        "src/main/java/com/acme/Base64ToUtf8Converter.java",
    ],
)
def test_paths_packages_and_ids_are_not_mistaken_for_keys(name):
    finding = _finding(title=f"Problem in {name}", file_path=name, line_start=0, rule_id=name)
    note = _build(_event(finding, repository=name[:100]))
    line = note.findings[0]
    assert (line.title, line.location, line.rule, note.repository) == (f"Problem in {name}", name, name, name)


@pytest.mark.parametrize(
    "secret",
    [
        KEY,
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
    ],
)
def test_keys_of_common_shapes_are_masked_in_titles_and_paths(secret):
    note = _build(
        _event(_finding(title=f"value {secret} in code", file_path=f"a/{secret}")), detail=Detail.FULL
    )
    assert secret not in _text(note)


@pytest.mark.parametrize(
    "secret",
    [
        "xoxb-" + "123456789012-123456789012-abcdefGhijKl",
        "sk-proj-Ab3dEf6hIj9k-Lm2nOp5qRs8t-Uv1wXy4z",
        "glpat-Ab3dEf-6hIj9kLm2nOp",
    ],
)
def test_issued_keys_made_of_short_parts_are_still_masked(secret):
    assert secret not in _text(_build(_event(_finding(title=f"leaked {secret}"))))


def test_a_value_after_a_secret_name_is_masked_even_when_it_looks_like_a_name():
    value = "550e8400-e29b-41d4-a716-446655440000"
    note = _build(_event(_finding(title=f"api_key = '{value}' is committed")))
    assert value not in _text(note)


@pytest.mark.parametrize(
    "secret",
    [
        "Zq8Lm2Xv-9Rt4Kp7W-n3Bs6",
        "550e8400-e29b-41d4-a716-446655440000",
        "keys/Zq8Lm2Xv_9Rt4Kp7W.txt",
        "keys/Zq8Lm2Xv_9Rt4Kp7W.ts",  # a source extension does not excuse a random file name
        "k3j9-x8q2-m5n7-p1r4-t6v0-z2b8",
        "x7f3a9/q2m8k1/d4n6p0",
    ],
)
def test_random_tokens_made_of_short_parts_and_uuids_are_masked(secret):
    assert secret.split("/")[-1][:6] not in _text(_build(_event(_finding(title=f"token {secret}"))))


def test_a_live_address_is_masked_segment_by_segment_and_stays_readable():
    key = "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"
    url = f"https://app.example.com/api/v2/reset/{key}?x=1"
    note = _build(_event(_finding(url=url, file_path=url, method="get"), scan_kind="live"))
    assert note.findings[0].location == "GET https://app.example.com/api/v2/reset/[masked]"
