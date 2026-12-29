"""Each injection proof against a route that has the flaw and twins that only look like it (ADR-026)."""

from __future__ import annotations

import json

import pytest

from engines.api_testing.oob_oracle import OOBSession
from tests.api_testing.injection_apps import BASE, Listener, outcomes, prove

pytestmark = pytest.mark.asyncio


def _post(path: str, **body: str) -> list[dict]:
    return [{"url": BASE + path, "method": "POST", "data": json.dumps(body)}]


def _cls(result, name: str) -> dict:
    return result["summary"]["classes"][name]


def _undecided(result) -> set[str]:
    return {u["test_id"] for u in result["summary"]["undecided"]}


# ------------------------------------------------------------------ SQL injection


async def test_should_confirm_sql_injection_when_a_true_condition_changes_the_answer_and_a_false_one_does_not():
    result = await prove("sqli", "/sqli/vuln?q=anna")
    assert outcomes(result) == {"FK-INJ001": "confirmed"}
    finding = result["findings"][0]
    assert finding["severity"] == "critical" and finding["parameter"] == "q" and finding["method"] == "GET"
    assert finding["owasp_category"].startswith("A03") and finding["attack_class"] == "injection_sql"
    assert finding["runtime_verified"] is True


async def test_should_report_nothing_when_the_input_is_used_as_a_plain_value():
    result = await prove("sqli", "/sqli/safe?q=anna")
    assert result["findings"] == [] and _cls(result, "sqli")["refused"] == 4


async def test_should_confirm_union_sql_injection_when_a_marker_row_comes_back():
    result = await prove("sqli", "/sqli/union?q=anna")
    assert outcomes(result) == {"FK-INJ004": "confirmed"}
    finding = result["findings"][0]
    assert finding["severity"] == "critical" and finding["cwe"] == "CWE-89"
    assert finding["proof_kind"] == "marker" and finding["runtime_verified"] is True


async def test_should_not_scan_for_union_columns_when_a_quote_changes_nothing():
    # On a quote-insensitive input the UNION proof stops after the quote probe: no ORDER BY column
    # scan and no UNION are sent at all (a blind sweep would be dozens of error-causing requests).
    from urllib.parse import unquote

    seen: list = []
    await prove("sqli", "/sqli/safe?q=anna", seen=seen)
    union_requests = [r for r in seen if "ORDER BY" in unquote(str(r.url)) or "UNION" in unquote(str(r.url))]
    assert union_requests == [], [unquote(str(r.url)) for r in union_requests]


async def test_should_not_call_it_union_injection_when_the_app_merely_echoes_the_term():
    result = await prove("sqli", "/sqli/union_echo?q=anna")
    assert "FK-INJ004" not in outcomes(result)


async def test_should_report_nothing_when_any_quote_changes_the_page_whatever_the_condition():
    result = await prove("sqli", "/sqli/suggests?q=anna")
    assert "FK-INJ001" not in outcomes(result) and "FK-INJ003" not in outcomes(result)


async def test_should_report_nothing_when_the_answer_follows_whatever_is_sent():
    for _ in range(5):  # the made-up values are random, so the page differs from run to run
        assert (await prove("sqli", "/sqli/varies?q=anna"))["findings"] == []


async def test_should_confirm_blind_sql_injection_only_by_a_delay_that_a_zero_wait_does_not_cause():
    result = await prove("sqli", "/sqli/blind?q=anna")
    assert outcomes(result) == {"FK-INJ003": "confirmed"}
    assert result["findings"][0]["proof_kind"] == "timing"


async def test_should_call_a_database_error_likely_and_never_confirmed():
    result = await prove("sqli", "/sqli/errors?q=anna")
    finding = next(f for f in result["findings"] if f["test_id"] == "FK-INJ002")
    assert finding["proof_outcome"] == "likely" and finding["severity"] == "info"
    assert (
        finding["triage_tier"] == "needs_review"
        and "not that the query can be changed" in finding["description"]
    )


async def test_should_report_nothing_for_an_error_page_that_does_not_come_from_a_database():
    assert (await prove("sqli", "/sqli/generic_error?q=anna"))["findings"] == []


async def test_should_confirm_sql_injection_in_a_sign_in_body_and_in_a_part_of_the_address():
    login = await prove("sqli", seeds=_post("/sqli/login", user="1", password="1"))
    assert outcomes(login) == {"FK-INJ001": "confirmed"}
    assert login["findings"][0]["parameter"] == "user" and login["findings"][0]["method"] == "POST"
    in_path = await prove("sqli", templates=["/people/{name}"])
    assert (
        outcomes(in_path) == {"FK-INJ001": "confirmed"} and in_path["findings"][0]["parameter_in"] == "path"
    )


# ------------------------------------------------------------------ command injection


async def test_should_confirm_command_injection_by_a_delay():
    result = await prove("cmd", "/cmd/vuln?host=example")
    assert outcomes(result) == {"FK-INJ010": "confirmed"}


async def test_should_confirm_command_injection_by_a_fetch_of_the_scans_own_address():
    listener = Listener()
    result = await prove("cmd", "/cmd/blind?host=example", listener=listener)
    assert outcomes(result) == {"FK-INJ011": "confirmed"}
    assert result["findings"][0]["proof_kind"] == "callback" and listener.issued >= 2  # a fresh one per phase


async def test_should_report_no_command_injection_for_the_twins():
    assert (await prove("cmd", "/cmd/safe?host=example"))["findings"] == []
    slow = await prove("cmd", "/cmd/slow?host=example")  # slow for any odd character, with a wait of zero too
    assert slow["findings"] == [] and "FK-INJ010" in _undecided(slow)
    preview = await prove("cmd", "/cmd/preview?host=example")  # fetches an address sent as plain text as well
    assert preview["findings"] == [] and "FK-INJ011" in _undecided(preview)


# ------------------------------------------------------------------ SSRF


async def test_should_confirm_that_the_server_fetches_an_address_it_is_given():
    result = await prove("ssrf", "/ssrf/vuln?url=https://example.org/a.png")
    assert outcomes(result) == {"FK-INJ020": "confirmed"}
    assert result["findings"][0]["owasp_category"].startswith("A10")


async def test_should_report_nothing_when_the_address_is_not_fetched():
    result = await prove("ssrf", "/ssrf/safe?url=https://example.org/a.png")
    assert result["findings"] == [] and _cls(result, "ssrf")["refused"] == 1


async def test_should_leave_a_name_lookup_without_a_fetch_undecided():
    result = await prove("ssrf", "/ssrf/lookup?url=https://example.org/a.png")
    assert result["findings"] == [] and _cls(result, "ssrf")["undecided"] == 1
    assert "looked up" in result["summary"]["undecided"][0]["reason"]


async def test_should_not_trust_a_listener_that_reports_a_fetch_of_an_address_never_sent():
    result = await prove("ssrf", "/ssrf/safe?url=https://example.org/", listener=Listener(True))
    assert result["findings"] == [] and "FK-INJ020" in _undecided(result)


async def test_should_say_the_class_did_not_run_when_no_input_holds_an_address():
    result = await prove("ssrf", "/ssrf/vuln?q=1")
    assert _cls(result, "ssrf") == {**_cls(result, "ssrf"), "status": "not_run", "inputs": 0}
    assert "no input" in _cls(result, "ssrf")["reason"]


# ------------------------------------------------------------------ XXE


async def test_should_confirm_that_the_xml_parser_fetches_an_external_entity():
    result = await prove("xxe", seeds=_post("/xxe/vuln", title="1", note="1"))
    assert outcomes(result) == {"FK-INJ030": "confirmed"}
    assert _cls(result, "xxe")["tests"] == 1  # one test for the route, not one per field


async def test_should_report_no_xxe_for_the_twins():
    assert (await prove("xxe", seeds=_post("/xxe/safe", title="1")))["findings"] == []
    text = await prove(
        "xxe", seeds=_post("/xxe/fetches_text", title="1")
    )  # fetches addresses in plain text too
    assert text["findings"] == [] and "FK-INJ030" in _undecided(text)
    refused = await prove("xxe", seeds=_post("/xxe/json", title="1"))
    assert _cls(refused, "xxe")["status"] == "not_run" and "does not accept" in _cls(refused, "xxe")["reason"]


# ------------------------------------------------------------------ template injection


async def test_should_confirm_template_injection_when_the_server_works_out_a_sum():
    result = await prove("ssti", "/ssti/vuln?name=sam")
    assert outcomes(result) == {"FK-INJ040": "confirmed"}


@pytest.mark.parametrize(
    "twin", ["/ssti/echo?name=sam", "/ssti/escaped?name=sam", "/ssti/calculator?name=sam"]
)
async def test_should_report_no_template_injection_when_the_text_only_comes_back(twin):
    result = await prove("ssti", twin)
    assert result["findings"] == [] and _cls(result, "ssti")["refused"] == 1


# ------------------------------------------------------------------ path traversal


async def test_should_confirm_path_traversal_and_keep_the_file_out_of_the_evidence():
    result = await prove("path_traversal", "/files/vuln?file=readme.txt")
    assert outcomes(result) == {"FK-INJ050": "confirmed"}
    stored = json.dumps(result["findings"][0])
    assert "daemon:x" not in stored and "root:x:0:0" not in stored and "not kept" in stored


@pytest.mark.parametrize("twin", ["/files/safe?file=readme.txt", "/files/mentions_root?file=readme.txt"])
async def test_should_report_no_path_traversal_for_the_twins(twin):
    assert (await prove("path_traversal", twin))["findings"] == []


# ------------------------------------------------------------------ open redirect


async def test_should_confirm_an_open_redirect_by_the_location_header_alone():
    seen: list = []
    result = await prove("open_redirect", "/go/vuln?next=/home", seen=seen)
    assert outcomes(result) == {"FK-INJ060": "confirmed"}
    assert all(r.url.host == "app.example.com" for r in seen)  # the made-up host is never called


async def test_should_report_no_open_redirect_for_the_twins():
    assert (await prove("open_redirect", "/go/safe?next=/home"))["findings"] == []
    always = await prove("open_redirect", "/go/always?next=/home")  # goes there whatever is sent
    assert always["findings"] == [] and "FK-INJ060" in _undecided(always)


# ------------------------------------------------------------------ reflected XSS


@pytest.mark.parametrize("route", ["/xss/vuln?q=tea", "/xss/attr?q=tea"])
async def test_should_call_an_unescaped_tag_likely_because_no_browser_ran_it(route):
    result = await prove("xss", route)
    finding = result["findings"][0]
    assert finding["test_id"] == "FK-INJ070" and finding["proof_outcome"] == "likely"
    assert finding["severity"] == "medium" and finding["runtime_verified"] is False
    assert "no browser ran it" in finding["description"]


@pytest.mark.parametrize(
    "twin", ["/xss/escaped?q=tea", "/xss/attr_quoted?q=tea", "/xss/json?q=tea", "/xss/script_text?q=tea"]
)
async def test_should_report_no_xss_where_the_tag_is_escaped_or_only_text(twin):
    result = await prove("xss", twin)
    assert result["findings"] == [] and _cls(result, "xss")["refused"] == 1


# ------------------------------------------------------------------ no listener


async def test_should_say_why_callback_proofs_did_not_run_without_a_listener(monkeypatch):
    monkeypatch.delenv("FORTKNOXX_EXPERIMENTAL", raising=False)
    import httpx

    from engines.api_testing.injection_candidates import candidates_for
    from engines.api_testing.injection_runner import InjectionConfig, run_injection_tests
    from tests.api_testing.injection_apps import app

    async with httpx.AsyncClient(transport=httpx.MockTransport(app(Listener()))) as client:
        cands = candidates_for(BASE, urls=["/ssrf/vuln?url=https://example.org/", "/cmd/vuln?host=a"])
        cfg = InjectionConfig(BASE, ["cmd", "ssrf"], budget=300, delay_s=0.3, wait_s=0.1, quiet_s=0.02)
        result = await run_injection_tests(cfg, client, cands, OOBSession("s"))
    assert _cls(result, "ssrf")["status"] == "not_run" and "switched off" in _cls(result, "ssrf")["reason"]
    assert outcomes(result) == {"FK-INJ010": "confirmed"}  # the delay proof needs no listener
    assert "switched off" in result["summary"]["callbacks"]
