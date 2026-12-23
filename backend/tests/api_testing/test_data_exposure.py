"""Fixtures per detector plus observer behaviour for passive data exposure (task 3.6)."""

from __future__ import annotations

import base64
import json

import pytest

from engines.api_testing.data_exposure import DataExposureObserver
from engines.api_testing.detectors import credential_key, real_value, scan_text


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


# Token-shaped fixtures are split so secret scanners (GitHub push protection,
# gitleaks) do not flag test data. All values are synthetic.
JWT = f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64({'sub': 'u1', 'role': 'admin'})}.c2lnbmF0dXJlLWJ5dGVz"
CARD = "4111111111111111"
SSN = "123-45-6789"
IBAN = "GB82WEST12345698765432"
AWS = "AKIA" + "Q3XK7M2PLR9WZB4T"
GH = "ghp" + "_aB3dE5gH7jK9mN1pQ3sT5vX7zA2cE4gH6jK8"
SLACK = "xox" + "b-123456789012-987654321098-aB3dE5gH7jK9mN1pQ3sT5vX7"
STRIPE = "sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc"
GOOGLE = "AI" + "zaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
PEM = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyz\n-----END RSA " + "PRIVATE KEY-----"
PASSWORD = "hunter2-Sup3r"


def names(text: str) -> set[str]:
    return {h.detector.name for h in scan_text(text)}


@pytest.mark.parametrize("text,detector", [
    (CARD, "payment-card"), ("card 4111 1111 1111 1111 ok", "payment-card"),
    ("5500-0055-5555-5559", "payment-card"), ("378282246310005", "payment-card"),
    (SSN, "us-ssn"), (IBAN, "iban"), ("GB82 WEST 1234 5698 7654 32", "iban"),
    ("DE89370400440532013000", "iban"), (JWT, "jwt"), (PEM, "private-key"),
    (AWS, "aws-access-key-id"), (GH, "github-token"), (SLACK, "slack-token"),
    (STRIPE, "stripe-live-key"), (GOOGLE, "google-api-key"),
    ("github_" + "pat_11ABCDEFG0aB3dE5gH7jK9_mN1pQ3sT5vX7zA2cE4", "github-token"),
])
def test_should_detect_valid_value(text, detector):
    assert detector in names(text)


@pytest.mark.parametrize("text,detector", [
    ("4111111111111112", "payment-card"),  # fails Luhn
    ("1234567812345670", "payment-card"),  # Luhn ok, unknown IIN
    ("1700000000000", "payment-card"),  # epoch millis
    ("0000000000000000", "payment-card"),
    ("000-12-3456", "us-ssn"), ("666-12-3456", "us-ssn"), ("900-12-3456", "us-ssn"),
    ("123-00-6789", "us-ssn"), ("123-45-0000", "us-ssn"), ("2023-12-25", "us-ssn"),
    ("GB82WEST12345698765433", "iban"),  # bad mod-97
    ("GB82WEST1234569876543", "iban"),  # wrong length
    ("XX82WEST12345698765432", "iban"),  # unknown country
    ("eyJhbGciOi.abc.def", "jwt"), ("aGVsbG8.d29ybGQ.Zm9v", "jwt"),
    ("eyJmb28iOiJiYXIifQ.eyJhIjoxfQ.sig1234", "jwt"),  # header lacks alg
    ("AKIA" + "A" * 16, "aws-access-key-id"),  # placeholder, no entropy
    ("AKIA" + "IOSFODNN7EXAMPLE", "aws-access-key-id"),
    ("ghp_" + "a" * 36, "github-token"),
    ("AIza" + "A" * 35, "google-api-key"),
    ("sk_" + "test_4eC39HqLyjWDarjtT1zdp7dc", "stripe-live-key"),
])
def test_should_not_detect_lookalike(text, detector):
    assert detector not in names(text)


def test_should_flag_only_real_credential_fields():
    assert credential_key("password") and credential_key("db_Password") and credential_key("api-key")
    assert credential_key("token", url_param=True) and not credential_key("token")
    assert not credential_key("password_hint") and not credential_key("passwordPolicy")
    assert real_value(PASSWORD)
    assert not any(real_value(x) for x in ("", "null", "****", "[REDACTED]", "<password>", "xxxx"))


def observe(body, *, url="https://api.test/v1/users/42", ctype="application/json",
            headers=None, req=None, status=200, identity="alice", obs=None, method="GET"):
    obs = obs or DataExposureObserver()
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    obs.observe(method, url, req or {}, status, {"content-type": ctype, **(headers or {})}, raw, identity)
    return obs


def test_should_report_jsonpath_and_ids_for_body_findings():
    obs = observe({"data": {"users": [{"n": 1}, {"n": 2}, {"n": 3}, {"ssn": SSN, "card": CARD}],
                            "secret": PASSWORD}})
    by_loc = {f["evidence"]["location"]: f for f in obs.findings()}
    assert by_loc["$.data.users[3].ssn"]["test_id"] == "FK-SDE001"
    assert by_loc["$.data.users[3].ssn"]["evidence"]["masked_sample"] == "***-**-6789"
    assert by_loc["$.data.users[3].card"]["evidence"]["masked_sample"] == "4111********1111"
    cred = by_loc["$.data.secret"]
    assert cred["test_id"] == "FK-SDE002" and cred["cwe"] == "CWE-522" and cred["severity"] == "high"
    f = by_loc["$.data.users[3].ssn"]
    assert (f["category"], f["line_start"], f["line_end"], f["runtime_verified"]) == ("data-exposure", 1, 1, True)
    assert f["detected_by"] == "FortKnoxx Data Exposure" and f["file_path"] == "/v1/users/42"
    assert f["evidence"]["endpoint"] == "GET /v1/users/{id}" and f["evidence"]["identity"] == "alice"


def test_should_set_medium_severity_for_iban_and_high_for_card():
    sev = {f["evidence"]["detector"]: f["severity"] for f in observe({"a": IBAN, "b": CARD}).findings()}
    assert sev == {"iban": "medium", "payment-card": "high"}


def test_should_scan_plain_text_line_wise():
    obs = observe(f"hello\nkey={AWS}\n".encode(), ctype="text/plain")
    (f,) = obs.findings()
    assert f["evidence"]["location"] == "body.line[2]" and f["evidence"]["masked_sample"] == "AKIA************ZB4T"


def test_should_flag_secrets_in_url_query_without_query_values_in_url():
    obs = observe({}, url=f"https://api.test/export?api_key={PASSWORD}&page=2&k={AWS}")
    found = {f["evidence"]["location"]: f for f in obs.findings()}
    assert set(found) == {"url.query.api_key", "url.query.k"}
    f = found["url.query.api_key"]
    assert f["test_id"] == "FK-SDE003" and f["cwe"] == "CWE-598"
    assert f["url"] == "https://api.test/export" and "?" not in f["url"]


def test_should_flag_secrets_in_response_headers():
    obs = observe({}, headers={"X-Debug-Token": GH, "X-Api-Key": PASSWORD, "X-Other": "fine"})
    found = {f["evidence"]["location"]: f for f in obs.findings()}
    assert set(found) == {"header.x-debug-token", "header.x-api-key"}
    assert all(f["test_id"] == "FK-SDE003" and f["cwe"] == "CWE-200" for f in found.values())


def test_should_ignore_own_jwt_on_login_but_not_elsewhere():
    login = observe({"access_token": JWT}, url="https://api.test/api/login", method="POST")
    assert login.findings() == []
    token = observe({"access_token": JWT}, url="https://api.test/oauth/token", method="POST")
    assert token.findings() == []
    leaked = observe({"owner_token": JWT}, url="https://api.test/v1/users/42")
    assert [f["evidence"]["detector"] for f in leaked.findings()] == ["jwt"]
    echoed = observe({"t": JWT}, url="https://api.test/v1/me", req={"Authorization": f"Bearer {JWT}"})
    assert echoed.findings() == []
    failed_login = observe({"debug": JWT}, url="https://api.test/login", status=500)
    assert len(failed_login.findings()) == 1


def test_should_dedupe_across_array_items_and_requests_and_cap():
    users = [{"ssn": f"123-45-{6000 + i}"} for i in range(50)]
    obs = observe({"users": users})
    (f,) = obs.findings()
    assert f["occurrences"] == 50
    observe({"users": users}, obs=obs)
    assert obs.findings()[0]["occurrences"] == 100
    assert len(observe({"users": users}, identity="bob", obs=obs).findings()) == 2
    capped = DataExposureObserver(max_per_endpoint_type=3)
    observe({f"field{i}": CARD for i in range(9)}, obs=capped)
    assert len(capped.findings()) == 3


def test_should_skip_oversized_and_binary_bodies():
    big = json.dumps({"ssn": SSN}).encode() + b" " * (2 * 1024 * 1024)
    assert observe(big).findings() == []
    assert observe(SSN.encode(), ctype="image/png").findings() == []


def test_should_never_store_raw_values():
    raws = [SSN, CARD, IBAN, JWT, AWS, GH, SLACK, STRIPE, GOOGLE, PASSWORD, "MIIEowIBAAKCAQEAxyz"]
    body = {"a": {"ssn": SSN, "card": CARD, "iban": IBAN, "jwt": JWT, "aws": AWS, "gh": GH,
                  "slack": SLACK, "stripe": STRIPE, "google": GOOGLE, "password": PASSWORD, "pem": PEM}}
    obs = observe(body, url=f"https://api.test/x?token={GH}", headers={"X-Key": AWS})
    dump = json.dumps(obs.findings())
    assert len(obs.findings()) >= 12
    for raw in raws:
        assert raw not in dump
    for f in obs.findings():
        assert len(f["evidence"]["sha256"]) == 64 and set(f["evidence"]) == {
            "detector", "location", "endpoint", "identity", "masked_sample", "sha256"}


def test_should_not_report_the_key_a_user_gets_to_set_up_two_factor():
    secret = {"setup": False, "secret": "JBSWY3DPEHPK3PXP", "email": "a@x.io", "setupToken": JWT}
    assert observe(secret, url="https://api.test/rest/2fa/status").findings() == []
    assert observe(secret, url="https://api.test/api/mfa/setup").findings() == []
    found = observe(secret, url="https://api.test/api/users/2").findings()  # anywhere else both are leaks
    assert {f["evidence"]["detector"] for f in found} == {"credential-field", "jwt"}
    # Still a leak on a two-factor path: every user's secret in a list, or a password hash.
    listed = observe({"users": [secret, secret]}, url="https://api.test/admin/mfa/users").findings()
    assert {f["evidence"]["detector"] for f in listed} == {"credential-field", "jwt"}
    hashed = observe({"password_hash": PASSWORD}, url="https://api.test/api/mfa/setup").findings()
    assert [f["test_id"] for f in hashed] == ["FK-SDE002"]
