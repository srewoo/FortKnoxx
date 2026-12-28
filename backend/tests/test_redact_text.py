"""Redaction of report text: it works on cut-off text, so it cannot rely on parsing."""

from __future__ import annotations

import pytest

from utils.redact_text import MASK, redact, redact_headers, redact_tree

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890"


@pytest.mark.parametrize(("text", "secret"), [
    ('{"user":"a","password":"hunter2secret"}', "hunter2secret"),
    ('{"password":"cut-off-in-the-midd', "cut-off"),
    ("grant=1&password=hunter2secret&x=1", "hunter2secret"),
    ("GET /a?access_token=abcd1234efgh&x=1", "abcd1234efgh"),
    ('<input type="hidden" name="password" value="hunter2secret">', "hunter2secret"),
    ("Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"),
    ("https://bob:pw12345@host.example/x", "pw12345"),
    (f"token is {JWT}", JWT),
    ("card 4111 1111 1111 1111 ok", "1111 1111 1111"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "MIIEow"),
    ("write to alice.smith@example.com", "alice.smith"),
    ('{"otp": 123456}', "123456"),
])  # fmt: skip
def test_should_remove_a_planted_secret(text, secret):
    assert secret not in redact(text)


def test_should_leave_ordinary_text_alone():
    text = '{"id": 9, "status": "paid", "note": "see order 12"}'
    assert redact(text) == text


def test_should_mask_session_headers_whole():
    got = redact_headers({"Cookie": "sid=1", "Accept": "*/*", "X-Api-Key": "k"})
    assert got == {"Cookie": MASK, "Accept": "*/*", "X-Api-Key": MASK}


def test_should_mask_secret_keys_anywhere_in_a_tree():
    got = redact_tree({"a": [{"password": "p", "name": "n"}], "token": "t"})
    assert got == {"a": [{"password": MASK, "name": "n"}], "token": MASK}
