"""Unit 6: which findings are the same one across scans."""

from __future__ import annotations

import pytest

from services.notify.identity import keys_of


def _code(**extra):
    base = {"file_path": "app/db.py", "line_start": 10, "cwe": "CWE-89", "title": "SQL injection",
            "code_snippet": "q = 'select ' + name", "fingerprint": "aaaa", "detected_by": "Semgrep"}  # fmt: skip
    return {**base, **extra}


def test_a_moved_line_still_shares_a_key():
    before = keys_of(_code(), "repository")
    after = keys_of(_code(line_start=40, fingerprint="bbbb"), "repository")
    assert set(before) & set(after) and before != after


def test_an_edited_line_is_a_new_finding():
    other = keys_of(_code(code_snippet="q = build(name)", fingerprint="bbbb"), "repository")
    assert not set(other) & set(keys_of(_code(), "repository"))


def test_requires_login_is_not_code():
    found = keys_of(_code(code_snippet="requires login"), "repository")
    assert found == ("fp:aaaa",)


def test_two_secrets_with_the_same_redacted_text_differ():
    def secret(line):
        return _code(category="secret-exposure", code_snippet="AKI***", rule_id="aws", line_start=line,
                     fingerprint=f"f{line}", cwe=None)  # fmt: skip

    assert not set(keys_of(secret(3), "repository")) & set(keys_of(secret(9), "repository"))


def test_a_dependency_survives_a_new_line_in_the_lockfile():
    def dep(line, fp):
        return {"category": "vulnerable-dependency", "package": "lodash", "cve_id": "CVE-2021-23337",
                "file_path": "package-lock.json", "line_start": line, "fingerprint": fp}  # fmt: skip

    assert set(keys_of(dep(1, "a"), "repository")) & set(keys_of(dep(90, "b"), "repository"))


def test_header_findings_on_one_url_differ_by_title_and_ids_in_paths_do_not_matter():
    def live(title, url):
        return {"title": title, "url": url, "category": "security-headers", "method": "GET"}

    hsts = keys_of(live("Missing HSTS", "https://app.example.com/users/41"), "live")
    assert hsts == keys_of(live("Missing HSTS", "https://app.example.com/users/99?x=1"), "live")
    assert hsts != keys_of(live("Missing CSP", "https://app.example.com/users/41"), "live")
    assert hsts[0].startswith("live:")


@pytest.mark.parametrize("finding", [{"title": "x", "file_path": "a"}, {}])
def test_a_finding_with_nothing_to_go_by_still_has_one_key(finding):
    (key,) = keys_of(finding, "repository")
    assert key.startswith("weak:")
