"""Dummy keys and names are not findings; anything that could be a real key still is."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from engines.triage.placeholder_secrets import only_harmless_values, split_placeholders
from services.scan_pipeline.refine import refine

REAL = "q7Zp9Lk2" + "Vx4Rt8Wm1Nc6"  # split so that secret scanners skip this file


@pytest.mark.parametrize(
    "line",
    [
        '"RECALL_APIKEY_US":              "DUMMY_recall_key_us",',
        'const apiKey = "DUMMY_recall_key"',
        'setRecallApiKeyEnv(t, "DUMMY_from_env")',
        'Secret = `{"KEY_US":"DUMMY_us","KEY_EU":"","KEY_JP":"DUMMY_jp"}`',
        "password: 'your-password-here'",
        'token = "xxxxxxxx"',
        '{Region: "ap-southeast-1", ApiKey: "fake-key"}',
        'ZOOM_INVALID_JOIN_TOKEN      SubStatus = "ZOOM_INVALID_JOIN_TOKEN"',
        'const RecallApiKeysSecretIDEnv = "RECALL_APIKEYS_SECRET_ID"',
        'return []string{"RECALL_APIKEY_US", "RECALL_APIKEY_EU"}',
        'password = os.getenv("DB_PASSWORD")',
    ],
)
def test_dummies_and_names_anywhere(line):
    assert only_harmless_values(line)


@pytest.mark.parametrize(
    "line",
    [
        f'apiKey = "{REAL}"',
        f'apiKey = "dummy_{REAL}"',
        f'{{"KEY_US": "DUMMY_us", "KEY_EU": "{REAL}"}}',
        f'Secret = `{{"KEY_US":"DUMMY_us","KEY_EU":"{REAL}"}}`',
        f"Secret = `{REAL}`",
        f'{{Auth: "{REAL}", ApiKey: "dummy"}}',
        'stripe = "sk_test_dummy"',
        'password = "hunter"',
        'password = "password"',
        'SECRET_KEY = "secret_key"',
        "AUTH_TOKEN: 'auth_token'",
        'adminPassword = "password"',
        'password = "SUPER_SECRET_PASSWORD"',
        'login("admin", "DB_PASSWORD")',
        'os.Setenv("DB_PASSWORD", "MY_SECRET_PASSWORD")',
        f'password = os.getenv("DB_PASSWORD", "{REAL}")',
        "client.connect(apiKey)",
        'apiKey = "DUMMY_unclosed',
        "",
    ],
)
def test_possible_secrets_are_kept_even_in_tests(line):
    assert not only_harmless_values(line, in_test_file=True)


def test_test_words_only_count_in_test_files():
    line = 'apiKey: "test-api-key",'
    assert only_harmless_values(line, in_test_file=True)
    assert not only_harmless_values(line)


def test_the_password_of_the_manual_is_a_real_one():
    line = 'POSTGRES_PASSWORD = "example"'
    assert not only_harmless_values(line)
    assert only_harmless_values(line, in_test_file=True)


def _finding(line, **extra):
    base = {
        "file_path": "a_test.go",
        "line_start": line,
        "line_end": line,
        "cwe": "CWE-798",
        "severity": "critical",
    }
    return {
        **base,
        "category": "Leaks Security",
        "title": "key",
        "description": "",
        "detected_by": "horusec",
        **extra,
    }


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "a_test.go").write_text(f'a := "DUMMY_key"\nb := "{REAL}"\n')
    return tmp_path


@pytest.mark.parametrize(
    "extra",
    [
        {"verified": True},
        {"cwe": "CWE-89", "category": "sqli"},
        {"file_path": "../outside.go"},
        {"file_path": "missing.go"},
        {"line_start": 0},
        {"line_start": None},
        {"line_end": 99},
    ],
)
def test_kept_when_verified_unrelated_or_unreadable(repo, extra):
    assert split_placeholders([_finding(1, **extra)], str(repo))[1] == []


@pytest.mark.asyncio
async def test_a_dummy_never_hides_the_real_key_next_to_it(repo, monkeypatch):
    ctx = SimpleNamespace(repo_path=str(repo), repo_id="r", report=None)
    out = await refine([_finding(1, description="longer description"), _finding(2)], ctx, None)
    assert [v["line_start"] for v in out.vulnerabilities + out.review_findings] == [2]
    assert [v["line_start"] for v in out.suppressed] == [1]
    assert "placeholder" in out.suppressed[0]["suppressed_reason"]
    monkeypatch.setenv("FORTKNOXX_PLACEHOLDER_SECRETS", "0")
    assert (await refine([_finding(1)], ctx, None)).suppressed == []
