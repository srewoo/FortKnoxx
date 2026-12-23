"""Suppress "hard-coded secret" findings whose value is a dummy or just a name.

``"RECALL_APIKEY_US": "DUMMY_recall_key_us"`` is not a leaked key, and neither is
``INVALID_JOIN_TOKEN = "INVALID_JOIN_TOKEN"``. A finding is
suppressed only when every value on the reported lines is provably harmless;
anything unclear (unreadable file, unbalanced quotes, one random-looking value)
is kept. Suppressed findings stay on the scan record with the reason.
Rollback: ``FORTKNOXX_PLACEHOLDER_SECRETS=0``.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

_SECRET_CWES = frozenset({"259", "321", "798"})
_SECRET_CATEGORIES = ("secret", "leaks", "credential")
_MAX_LINES = 10

# Nobody uses these in a working credential.
_DUMMY_WORDS = frozenset({"dummy", "fake", "placeholder", "example", "redacted", "your"})
# These can be real default passwords, so they only count inside test files.
_TEST_WORDS = frozenset({"test", "testing", "mock", "sample", "demo", "stub", "changeme", "foo", "bar"})
# Only what a language's test tools treat as a test: speed-test.ts and api_spec.py are ordinary code.
_TEST_FILE = re.compile(
    r"(^|/)(__tests__|__mocks__|__fixtures__|testdata|mocks|androidTest)/|^(fixtures|e2e)/"
    r"|(^|/)([Tt]ests?|cypress|e2e)/([^/]+/)*(?![^/]*\.go$)[^/]*$|^tests?/"
    r"|(^|/)(test_[^/]*\.(py|rb)|conftest\.py)$|_test\.(go|py|rb|exs|dart|cc|cpp)$|_spec\.rb$"
    r"|\.(test|spec)\.[cm]?[jt]sx?$"
)
_JVM_TEST = re.compile(r"(Tests?|[a-z0-9]IT)\.(java|kt|scala|groovy|cs)$")
_SHIPPED = re.compile(r"(^|/)src/main/")

# "sk_test_..." and friends are issued by a provider, whatever words they contain.
_ISSUED_KEY = re.compile(r"^(sk|pk|rk|whsec|gh[pousr]|github_pat|glpat|xox[a-z]|AKIA|ASIA|AIza|eyJ)", re.I)
_WORD = re.compile(r"([A-Za-z]{1,15})\d{0,4}|\d{1,4}")
_QUOTED = re.compile(r"\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'|`([^`]*)`")
_SECRET_WORD = re.compile(r"key|secret|token|passw|pwd|credential", re.I)
_CONSTANT = re.compile(r"[A-Z]+(_[A-Z]+)+")
# `apiKey: "..."`, or the argument after a name: setenv("API_KEY", "..."). Not a list of names.
_KIND = r"(key|secret|token|passw|pwd|credential)\w*[\"'`]?\s*"
_SECRET_NAME = re.compile(rf"{_KIND}(:=|:|=)\s*$|\([^()\[\]{{}}]*{_KIND},\s*$", re.I)


def enabled() -> bool:
    return os.environ.get("FORTKNOXX_PLACEHOLDER_SECRETS", "1") != "0"


def is_test_file(path: str) -> bool:
    if _SHIPPED.search(path):
        return False
    return bool(_TEST_FILE.search(path) or _JVM_TEST.search(path))


def is_secret_finding(finding: dict[str, Any]) -> bool:
    cwe = re.search(r"\d+", str(finding.get("cwe") or ""))
    category = str(finding.get("category") or "").lower()
    return bool(cwe and cwe.group() in _SECRET_CWES) or any(word in category for word in _SECRET_CATEGORIES)


def string_values(text: str) -> list[tuple[str, bool]] | None:
    """``(value, has a secret-like name)`` for each string; None if the quotes don't pair up."""
    if re.search(r"[\"'`]", _QUOTED.sub("", text)):
        return None
    found: list[tuple[str, bool]] = []
    for match in _QUOTED.finditer(text):
        value = next(g for g in match.groups() if g is not None)
        if re.match(r"\s*:(?!=)", text[match.end() :]):
            continue  # a map key, not a value
        if match.group(3) is not None and '"' in value:
            inner = string_values(value)  # JSON inside a raw string
            if inner is None:
                return None
            found += inner
        elif value.strip():
            found.append((value, bool(_SECRET_NAME.search(text[: match.start()]))))
    return found


def _words(value: str) -> list[str] | None:
    """Lower-case words of ``value``, or None if any part looks random."""
    if len(value) > 80 or _ISSUED_KEY.match(value):
        return None
    words = []
    for part in filter(None, re.split(r"[^A-Za-z0-9]+", value)):
        match = _WORD.fullmatch(part)
        if not match:
            return None
        words.append((match.group(1) or "").lower())
    return words


def _is_dummy(value: str, in_test_file: bool) -> bool:
    if re.fullmatch(r"[xX*.\-]{3,}", value):
        return True
    words = _words(value)
    if words == ["example"] and not in_test_file:
        return False  # POSTGRES_PASSWORD = "example" is copied from the manual and works
    allowed = _DUMMY_WORDS | _TEST_WORDS if in_test_file else _DUMMY_WORDS
    return words is not None and any(word in allowed for word in words)


def _is_name(value: str, is_named: bool, identifiers: set[str]) -> bool:
    """True if ``value`` names a variable or status instead of holding a secret."""
    words = _words(value)
    # One word is never enough: `password = "password"` is a real, bad password.
    if words is None or len(words) < 2:
        return False
    joined = "".join(words)
    if is_named and value == value.lower() and joined in identifiers:
        return False  # SECRET_KEY = "secret_key" is a real, bad key
    if any(joined in identifier for identifier in identifiers):
        return True  # JOIN_TOKEN = "JOIN_TOKEN", secretIdEnv = "SECRET_ID"
    # getenv("DB_PASSWORD"), but not password = "SUPER_SECRET_PASSWORD"
    return not is_named and bool(_CONSTANT.fullmatch(value) and _SECRET_WORD.search(value))


def only_harmless_values(text: str, *, in_test_file: bool = False) -> bool:
    """True if ``text`` has string values and none of them can be a real secret."""
    values = string_values(text)
    if not values:
        return False
    named = any(is_named for _, is_named in values)
    code = _QUOTED.sub(" ", text)
    identifiers = {re.sub(r"_", "", name).lower() for name in re.findall(r"[A-Za-z_]\w*", code)}
    return all(
        # Next to a named dummy, a plain word such as a region is fine too.
        _is_dummy(value, in_test_file)
        or _is_name(value, is_named, identifiers)
        or (named and not is_named and _words(value) is not None)
        for value, is_named in values
    )


def source_lines(finding: dict[str, Any], repo_path: str) -> tuple[str, str] | None:
    """``(path in the repository, reported lines)`` or None if they can't be read."""
    start = finding.get("line_start")
    end = finding.get("line_end") or start
    if not isinstance(start, int) or not isinstance(end, int) or start < 1 or end - start >= _MAX_LINES:
        return None
    root = Path(repo_path).resolve()
    try:
        path = (root / str(finding.get("file_path") or "")).resolve()
        relative = path.relative_to(root).as_posix()
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return None
    return relative, "\n".join(lines[start - 1 : max(end, start)])


def split_placeholders(
    findings: list[dict[str, Any]], repo_path: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return ``(kept, suppressed)``. A secret the scanner verified is always kept."""
    kept, suppressed = [], []
    for finding in findings:
        source = None
        if is_secret_finding(finding) and not finding.get("verified"):
            source = source_lines(finding, repo_path)
        if source and only_harmless_values(source[1], in_test_file=is_test_file(source[0])):
            suppressed.append({**finding, "suppressed_reason": "placeholder: the value is a dummy or a name"})
        else:
            kept.append(finding)
    return kept, suppressed
